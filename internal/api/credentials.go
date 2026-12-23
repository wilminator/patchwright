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
	"github.com/wilminator/patchwright/internal/vault"
)

// Credentials are global-admin only: they are not tied to a group, and a
// credential (say, a domain admin account) may be used on many servers.
//
// Secrets are write-only (architecture §7.3). They arrive in a request,
// are sealed by the vault immediately, and only ciphertext reaches the
// store. No response ever includes a secret, because model.Credential has
// no secret field at all.

type credentialInput struct {
	Name        *string            `json:"name"`
	AccountType *model.AccountType `json:"account_type"`
	Username    *string            `json:"username"`
	SSHAuth     *model.SSHAuth     `json:"ssh_auth"`
	WindowsAuth *model.WindowsAuth `json:"windows_auth"`
	Sudo        *bool              `json:"sudo"`
	// SudoPassword: answer sudo's prompt with the stored password.
	SudoPassword *bool   `json:"sudo_password"`
	SSHUsername  *string `json:"ssh_username"`
	// Secret holds what is being set. On an update only the fields sent are
	// replaced: a new password keeps the stored key, and the other way round.
	Secret *model.Secret `json:"secret"`
}

func (in credentialInput) apply(c *model.Credential) {
	if in.Name != nil {
		c.Name = strings.TrimSpace(*in.Name)
	}
	if in.AccountType != nil {
		c.AccountType = *in.AccountType
	}
	if in.Username != nil {
		c.Username = strings.TrimSpace(*in.Username)
	}
	if in.SSHAuth != nil {
		c.SSHAuth = *in.SSHAuth
	}
	if in.WindowsAuth != nil {
		c.WindowsAuth = *in.WindowsAuth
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
}

func validateCredential(c model.Credential) error {
	if c.Name == "" {
		return BadRequest("name is required")
	}
	if !slices.Contains(model.AccountTypes, c.AccountType) {
		return BadRequest("account_type must be directory, windows_local or linux_local")
	}
	if !slices.Contains([]model.SSHAuth{model.SSHAuthPassword, model.SSHAuthKey, model.SSHAuthCert}, c.SSHAuth) {
		return BadRequest("ssh_auth must be password, key or cert")
	}
	if c.WindowsAuth != model.WindowsKerberos && c.WindowsAuth != model.WindowsNTLM {
		return BadRequest("windows_auth must be kerberos or ntlm")
	}
	if c.Username == "" {
		return BadRequest("username is required")
	}
	if c.SudoPassword && !c.Sudo {
		return BadRequest("sudo_password needs sudo to be on")
	}
	// One name per account, written the way its type needs.
	switch c.AccountType {
	case model.AccountDirectory:
		if c.WindowsAuth == model.WindowsKerberos {
			// Kerberos needs the realm, which is the DNS domain name; catch
			// a NetBIOS "CORP\\alice" now rather than at the first job.
			if err := winrm.ValidateKerberosUser(c.Username); err != nil {
				return BadRequest("%s", strings.TrimPrefix(err.Error(), "winrm: "))
			}
		}
	case model.AccountWindowsLocal:
		if model.HasDomain(c.Username) {
			return BadRequest("a local Windows account is just the account name, for example Administrator")
		}
	case model.AccountLinuxLocal:
		if strings.ContainsAny(c.Username, `@\\`) {
			return BadRequest("a local Linux account is just the account name, for example patchwright; use a directory account for a directory login")
		}
	}
	if c.SSHUsername != "" && c.AccountType != model.AccountDirectory {
		return BadRequest("the SSH login name is only for directory accounts")
	}
	return nil
}

// validateSecret checks the stored secret (after merging a change into the
// old one) has what the credential signs in with.
func validateSecret(c model.Credential, s model.Secret) error {
	switch c.SSHAuth {
	case model.SSHAuthPassword:
		if s.Password == "" {
			return BadRequest("secret.password is required: SSH signs in with the password")
		}
	case model.SSHAuthKey:
		if strings.TrimSpace(s.PrivateKey) == "" {
			return BadRequest("secret.private_key is required: SSH signs in with a key")
		}
	}
	// ssh_auth "cert" stores nothing: the certificate is signed for each connection.
	if c.SudoPassword && s.Password == "" && s.SudoPassword == "" {
		return BadRequest("secret.sudo_password is required: the credential stores no password to answer sudo with")
	}
	return nil
}

// openSecret returns a credential's stored secret.
func (a *API) openSecret(ctx context.Context, id int64) (model.Secret, error) {
	ct, wk, err := a.st.GetCredentialSecret(ctx, id)
	if err != nil {
		return model.Secret{}, err
	}
	return vault.OpenSecret(ctx, a.sealer, ct, wk)
}

// merge overlays the fields that are set in in onto old.
func merge(old, in model.Secret) model.Secret {
	if in.Password != "" {
		old.Password = in.Password
	}
	if in.PrivateKey != "" {
		old.PrivateKey = in.PrivateKey
		old.Passphrase = in.Passphrase // a key and its passphrase go together
	}
	if in.SudoPassword != "" {
		old.SudoPassword = in.SudoPassword
	}
	return old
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
	in.apply(&c)
	if c.AccountType == "" {
		return BadRequest("account_type is required: directory, windows_local or linux_local")
	}
	c.ApplyDefaults()
	if err := validateCredential(c); err != nil {
		return err
	}
	var sec model.Secret
	if in.Secret != nil {
		sec = *in.Secret
	}
	if err := validateSecret(c, sec); err != nil {
		return err
	}
	ct, wk, err := a.seal(r.Context(), sec)
	if err != nil {
		return err
	}
	created, err := a.st.CreateCredential(r.Context(), c, ct, wk)
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "credential.create", credTarget(created.ID), map[string]any{"name": c.Name, "account_type": c.AccountType, "ssh_auth": c.SSHAuth, "username": c.Username})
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
	in.apply(&c)
	c.ApplyDefaults()
	if err := validateCredential(c); err != nil {
		return err
	}
	// The stored secret and the change are checked together, so turning on
	// key sign-in without a key (or sudo_password without any password) is
	// refused now rather than at the first job.
	merged, err := a.openSecret(r.Context(), id)
	if err != nil {
		return err
	}
	if in.Secret != nil {
		merged = merge(merged, *in.Secret)
	}
	if err := validateSecret(c, merged); err != nil {
		return err
	}
	updated, err := a.st.UpdateCredential(r.Context(), c)
	if err != nil {
		return err
	}
	if in.Secret != nil {
		ct, wk, err := a.seal(r.Context(), merged)
		if err != nil {
			return err
		}
		if err := a.st.UpdateCredentialSecret(r.Context(), id, ct, wk); err != nil {
			return err
		}
	}
	a.audit(r.Context(), p, "credential.update", credTarget(id), map[string]any{
		"name": c.Name, "account_type": c.AccountType, "ssh_auth": c.SSHAuth, "username": c.Username, "sudo": c.Sudo, "secret_replaced": in.Secret != nil,
	})
	var rotation any
	if in.Secret != nil && in.Secret.Password != "" {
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
