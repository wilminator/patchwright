package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport/winrm"
)

// Credentials are global-admin only: they are not tied to a group, and a
// credential (say, a domain admin account) may be used on many servers.
//
// Secrets are write-only (architecture §7.3). They arrive in a request,
// are sealed by the vault immediately, and only ciphertext reaches the
// store. No response ever includes a secret, because model.Credential has
// no secret field at all.

var credentialKinds = []model.CredentialKind{model.CredSSHKey, model.CredSSHPassword, model.CredWinRMPassword, model.CredWinRMKerberos, model.CredSSHCert}

type credentialInput struct {
	Name     *string               `json:"name"`
	// Kind is the older way to say what the credential is; account_type and
	// auth replace it and win when both are sent.
	Kind        *model.CredentialKind `json:"kind"`
	AccountType *model.AccountType    `json:"account_type"`
	Auth        *string               `json:"auth"`
	Username *string               `json:"username"`
	Sudo     *bool                 `json:"sudo"`
	// SudoPassword: answer sudo's prompt with the stored password.
	SSHUsername  *string       `json:"ssh_username"`
	SudoPassword *bool         `json:"sudo_password"`
	Secret       *model.Secret `json:"secret"`
}

func (in credentialInput) apply(c *model.Credential) error {
	if in.Name != nil {
		c.Name = strings.TrimSpace(*in.Name)
	}
	if in.Kind != nil {
		c.Kind = *in.Kind
		if in.AccountType == nil {
			c.AccountType = "" // inferred again below
		}
	}
	if in.AccountType != nil {
		c.AccountType = *in.AccountType
	}
	if in.Username != nil {
		c.Username = strings.TrimSpace(*in.Username)
	}
	if in.Sudo != nil {
		c.Sudo = *in.Sudo
	}
	if in.SudoPassword != nil {
		c.SudoPassword = *in.SudoPassword
	}
	if in.SSHUsername != nil {
		c.SSHUsername = strings.TrimSpace(*in.SSHUsername)
	}
	if in.AccountType != nil || in.Auth != nil {
		// account type and authentication choose the stored kind.
		if c.AccountType == "" {
			c.AccountType = model.InferAccountType(c.Kind, c.Username, c.SSHUsername)
		}
		auth := model.AuthFor(c.Kind)
		if in.Auth != nil {
			auth = *in.Auth
		}
		if !slices.Contains(model.AccountTypes, c.AccountType) {
			return BadRequest("account_type must be directory, windows_local or linux_local")
		}
		k, err := model.KindFor(c.AccountType, auth)
		if err != nil {
			return BadRequest("%s", err.Error())
		}
		c.Kind = k
	}
	if c.AccountType == "" {
		c.AccountType = model.InferAccountType(c.Kind, c.Username, c.SSHUsername)
	}
	return nil
}

func validateCredential(c model.Credential) error {
	if c.Name == "" {
		return BadRequest("name is required")
	}
	if !slices.Contains(credentialKinds, c.Kind) {
		return BadRequest("choose an account type (directory, windows_local or linux_local) and how it signs in (password, ssh_key or ssh_cert)")
	}
	if c.Username == "" {
		return BadRequest("username is required")
	}
	if err := validateAccountName(c); err != nil {
		return err
	}
	if c.SudoPassword && !c.Sudo {
		return BadRequest("sudo_password needs sudo to be on")
	}
	if c.Kind == model.CredWinRMKerberos {
		// Kerberos needs the realm, which is the DNS domain name; catch a
		// NetBIOS "CORP\\alice" now rather than at the first job.
		if err := winrm.ValidateKerberosUser(c.Username); err != nil {
			return BadRequest("%s", strings.TrimPrefix(err.Error(), "winrm: "))
		}
	}
	return nil
}

// validateAccountName checks that the one login name is written the way its
// account type needs, so each transport can derive its own spelling.
func validateAccountName(c model.Credential) error {
	u := c.Username
	switch c.AccountType {
	case model.AccountDirectory:
		if !strings.Contains(u, "@") && !strings.Contains(u, `\`) {
			return BadRequest("a directory account is named user@domain (for example svc-patch@corp.example.com)")
		}
	case model.AccountWindowsLocal:
		if strings.Contains(u, "@") || (strings.Contains(u, `\`) && !strings.HasPrefix(u, `.\`)) {
			return BadRequest("a local Windows account is just the account name (for example Administrator); Patchwright writes it as .\\name where Windows needs that")
		}
	case model.AccountLinuxLocal:
		if strings.ContainsAny(u, `@\`) {
			return BadRequest("a local Linux account is just the account name (for example patchwright); a directory account is a directory account")
		}
	}
	if c.SSHUsername != "" && c.AccountType != model.AccountDirectory {
		return BadRequest("the SSH login name override is only for directory accounts")
	}
	return nil
}

// validateSecret checks the secret has what its kind needs.
func validateSecret(kind model.CredentialKind, sudoPassword bool, s model.Secret) error {
	if sudoPassword && (kind == model.CredSSHKey || kind == model.CredSSHCert) && s.SudoPassword == "" {
		return BadRequest("secret.sudo_password is required: the login has no password to answer sudo with")
	}
	switch kind {
	case model.CredSSHKey:
		if strings.TrimSpace(s.PrivateKey) == "" {
			return BadRequest("secret.private_key is required for ssh_key")
		}
	case model.CredSSHCert:
		// Nothing but an optional sudo password is stored: the certificate
		// is signed for each connection.
	default:
		if s.Password == "" {
			return BadRequest("secret.password is required for %s", kind)
		}
	}
	return nil
}

// seal encrypts a secret. The plaintext is the JSON form of model.Secret;
// the job runner decodes the same form after vault Open.
func (a *API) seal(ctx context.Context, s model.Secret) (ct, wk []byte, err error) {
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)
	return a.sealer.Seal(ctx, plain)
}

func (a *API) listCredentials(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	cs, err := a.st.ListCredentials(r.Context())
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, Items(cs))
	return nil
}

func (a *API) createCredential(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in credentialInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	c := model.Credential{CreatedBy: p.Username}
	if err := in.apply(&c); err != nil {
		return err
	}
	if err := validateCredential(c); err != nil {
		return err
	}
	if in.Secret == nil && c.Kind == model.CredSSHCert && !c.SudoPassword {
		in.Secret = &model.Secret{}
	}
	if in.Secret == nil {
		return BadRequest("secret is required")
	}
	if err := validateSecret(c.Kind, c.SudoPassword, *in.Secret); err != nil {
		return err
	}
	ct, wk, err := a.seal(r.Context(), *in.Secret)
	if err != nil {
		return err
	}
	created, err := a.st.CreateCredential(r.Context(), c, ct, wk)
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "credential.create", credTarget(created.ID), map[string]any{"name": c.Name, "kind": c.Kind, "account_type": c.AccountType, "username": c.Username})
	WriteJSON(w, http.StatusCreated, credentialResponse{Credential: created, Rotation: a.afterSecret(r.Context(), created.ID, p)})
	return nil
}

func (a *API) updateCredential(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	c, err := a.st.GetCredential(r.Context(), id)
	if err != nil {
		return err
	}
	var in credentialInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	oldKind := c.Kind
	wasSudoPassword := c.SudoPassword
	if err := in.apply(&c); err != nil {
		return err
	}
	if err := validateCredential(c); err != nil {
		return err
	}
	// The old secret was shaped for the old kind (a password is not a key),
	// so changing kind requires sending a new secret.
	if c.Kind != oldKind && in.Secret == nil {
		return BadRequest("changing kind requires a new secret")
	}
	if in.SudoPassword != nil && *in.SudoPassword && !wasSudoPassword && in.Secret == nil &&
		(c.Kind == model.CredSSHKey || c.Kind == model.CredSSHCert) {
		return BadRequest("turning on sudo_password for a key or certificate login needs secret.sudo_password")
	}
	if in.Secret != nil {
		if err := validateSecret(c.Kind, c.SudoPassword, *in.Secret); err != nil {
			return err
		}
	}
	updated, err := a.st.UpdateCredential(r.Context(), c)
	if err != nil {
		return err
	}
	if in.Secret != nil {
		ct, wk, err := a.seal(r.Context(), *in.Secret)
		if err != nil {
			return err
		}
		if err := a.st.UpdateCredentialSecret(r.Context(), id, ct, wk); err != nil {
			return err
		}
	}
	a.audit(r.Context(), p, "credential.update", credTarget(id), map[string]any{
		"name": c.Name, "kind": c.Kind, "username": c.Username, "sudo": c.Sudo, "secret_replaced": in.Secret != nil,
	})
	var rotation any
	if in.Secret != nil {
		rotation = a.afterSecret(r.Context(), id, p)
	}
	WriteJSON(w, http.StatusOK, credentialResponse{Credential: updated, Rotation: rotation})
	return nil
}

// credentialResponse is a credential plus, when storing its password
// triggered a rotation, what that did.
type credentialResponse struct {
	model.Credential
	Rotation any `json:"rotation,omitempty"`
}

func (a *API) afterSecret(ctx context.Context, id int64, p auth.Principal) any {
	if a.afterSecretSet == nil {
		return nil
	}
	return a.afterSecretSet(ctx, id, p.Username)
}

func (a *API) deleteCredential(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.st.DeleteCredential(r.Context(), id); err != nil {
		return err // ErrConflict (409) when a server still uses it
	}
	a.audit(r.Context(), p, "credential.delete", credTarget(id), nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func credTarget(id int64) string { return fmt.Sprintf("credential:%d", id) }
