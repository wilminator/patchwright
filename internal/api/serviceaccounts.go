package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// A service account is a user (source "service") that cannot log in. It has
// roles like anyone; its API keys carry scopes that only narrow them.

const serviceUserPrefix = "svc:"

var serviceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

// ServiceAccount is the API form of a service account.
type ServiceAccount struct {
	ID          int64               `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Disabled    bool                `json:"disabled"`
	Roles       []model.Role        `json:"roles"`
	GroupRoles  []model.RoleBinding `json:"group_roles"`
	CreatedAt   time.Time           `json:"created_at"`
	Keys        []model.APIKey      `json:"keys"`
}

func toServiceAccount(u model.User, keys []model.APIKey) ServiceAccount {
	if keys == nil {
		keys = []model.APIKey{}
	}
	if u.Roles == nil {
		u.Roles = []model.Role{}
	}
	if u.GroupRoles == nil {
		u.GroupRoles = []model.RoleBinding{}
	}
	return ServiceAccount{
		ID: u.ID, Name: strings.TrimPrefix(u.Username, serviceUserPrefix), Description: u.DisplayName,
		Disabled: u.Disabled, Roles: u.Roles, GroupRoles: u.GroupRoles, CreatedAt: u.CreatedAt, Keys: keys,
	}
}

func (a *API) serviceAccount(r *http.Request) (model.User, error) {
	id, err := PathID(r, "id")
	if err != nil {
		return model.User{}, err
	}
	u, err := a.st.GetUser(r.Context(), id)
	if err != nil || u.Source != "service" {
		if err == nil || errors.Is(err, store.ErrNotFound) {
			return model.User{}, NotFound("service account not found")
		}
		return model.User{}, err
	}
	return u, nil
}

// checkGrant refuses roles the caller does not hold themselves, so making a
// service account cannot raise anyone's rights.
func checkGrant(p auth.Principal, roles []model.Role, bindings []model.RoleBinding) error {
	for _, r := range roles {
		if r.Rank() == 0 {
			return BadRequest("unknown or ungrantable role %q (service accounts get viewer, operator or admin)", r)
		}
		if !p.Has(r) {
			return &Error{http.StatusForbidden, "forbidden", fmt.Sprintf("you cannot grant the %s role: you do not hold it", r)}
		}
	}
	for _, b := range bindings {
		if b.Role.Rank() == 0 {
			return BadRequest("unknown or ungrantable role %q", b.Role)
		}
		if b.GroupID == nil {
			if !p.Has(b.Role) {
				return &Error{http.StatusForbidden, "forbidden", fmt.Sprintf("you cannot grant the %s role: you do not hold it", b.Role)}
			}
			continue
		}
		if !p.Has(b.Role) && p.GroupRoles[*b.GroupID].Rank() < b.Role.Rank() {
			return &Error{http.StatusForbidden, "forbidden", fmt.Sprintf("you cannot grant the %s role on group %d: you do not hold it there", b.Role, *b.GroupID)}
		}
	}
	return nil
}

func (a *API) listServiceAccounts(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	users, err := a.st.ListUsers(r.Context())
	if err != nil {
		return err
	}
	keys, err := a.st.ListAPIKeys(r.Context(), 0)
	if err != nil {
		return err
	}
	byAcct := map[int64][]model.APIKey{}
	for _, k := range keys {
		byAcct[k.ServiceAccountID] = append(byAcct[k.ServiceAccountID], k)
	}
	out := []ServiceAccount{}
	for _, u := range users {
		if u.Source == "service" {
			out = append(out, toServiceAccount(u, byAcct[u.ID]))
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

type serviceAccountReq struct {
	Name        string               `json:"name"`
	Description *string              `json:"description"`
	Disabled    *bool                `json:"disabled"`
	Roles       *[]model.Role        `json:"roles"`
	GroupRoles  *[]model.RoleBinding `json:"group_roles"`
}

func (a *API) createServiceAccount(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in serviceAccountReq
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if !serviceNameRE.MatchString(in.Name) {
		return BadRequest("name must be 2-63 characters: lower-case letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	u := model.User{Username: serviceUserPrefix + in.Name, Source: "service", Roles: []model.Role{}}
	if in.Description != nil {
		u.DisplayName = *in.Description
	}
	if in.Roles != nil {
		u.Roles = *in.Roles
	}
	var bindings []model.RoleBinding
	if in.GroupRoles != nil {
		bindings = *in.GroupRoles
	}
	if err := checkGrant(p, u.Roles, bindings); err != nil {
		return err
	}
	created, err := a.st.CreateUser(r.Context(), u, "")
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return &Error{http.StatusConflict, "conflict", fmt.Sprintf("a service account or user named %q already exists", in.Name)}
		}
		return err
	}
	if len(bindings) > 0 {
		if err := a.st.SetUserGroupRoles(r.Context(), created.ID, bindings); err != nil {
			return err
		}
		if created, err = a.st.GetUser(r.Context(), created.ID); err != nil {
			return err
		}
	}
	a.audit(r.Context(), p, "service_account.create", fmt.Sprintf("service_account:%d", created.ID),
		map[string]any{"name": in.Name, "roles": created.Roles, "group_roles": created.GroupRoles})
	WriteJSON(w, http.StatusCreated, toServiceAccount(created, nil))
	return nil
}

func (a *API) updateServiceAccount(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, err := a.serviceAccount(r)
	if err != nil {
		return err
	}
	var in serviceAccountReq
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Name != "" && in.Name != strings.TrimPrefix(u.Username, serviceUserPrefix) {
		return BadRequest("a service account cannot be renamed")
	}
	var bindings *[]model.RoleBinding = in.GroupRoles
	var roles []model.Role
	if in.Roles != nil {
		roles = *in.Roles
	}
	var bs []model.RoleBinding
	if bindings != nil {
		bs = *bindings
	}
	if err := checkGrant(p, roles, bs); err != nil {
		return err
	}
	if in.Description != nil {
		u.DisplayName = *in.Description
	}
	if in.Disabled != nil {
		u.Disabled = *in.Disabled
	}
	if in.Roles != nil {
		u.Roles = *in.Roles
	}
	if u, err = a.st.UpdateUser(r.Context(), u); err != nil {
		return err
	}
	if bindings != nil {
		if err := a.st.SetUserGroupRoles(r.Context(), u.ID, *bindings); err != nil {
			return err
		}
	}
	if u, err = a.st.GetUser(r.Context(), u.ID); err != nil {
		return err
	}
	keys, _ := a.st.ListAPIKeys(r.Context(), u.ID)
	a.audit(r.Context(), p, "service_account.update", fmt.Sprintf("service_account:%d", u.ID),
		map[string]any{"disabled": u.Disabled, "roles": u.Roles, "group_roles": u.GroupRoles})
	WriteJSON(w, http.StatusOK, toServiceAccount(u, keys))
	return nil
}

func (a *API) deleteServiceAccount(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, err := a.serviceAccount(r)
	if err != nil {
		return err
	}
	if err := a.st.DeleteUser(r.Context(), u.ID); err != nil {
		return err
	}
	a.audit(r.Context(), p, "service_account.delete", fmt.Sprintf("service_account:%d", u.ID), map[string]any{"name": u.Username})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type createKeyReq struct {
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	ExpiryDays int      `json:"expiry_days"`
}

// createKey handles POST /service-accounts/{id}/keys. The secret is in the
// response and nowhere else, ever.
func (a *API) createKey(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, err := a.serviceAccount(r)
	if err != nil {
		return err
	}
	var in createKeyReq
	if err := decode(w, r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return BadRequest("name is required (at most 100 characters)")
	}
	if len(in.Scopes) == 0 {
		return BadRequest("scopes are required: list what the script needs, e.g. [\"servers:read\"] (GET /api-scopes lists them)")
	}
	for _, s := range in.Scopes {
		if !auth.ValidScope(s) {
			return BadRequest("unknown scope %q (GET /api-scopes lists them)", s)
		}
	}
	if in.ExpiryDays == 0 {
		in.ExpiryDays = 90
	}
	if in.ExpiryDays < 1 || in.ExpiryDays > 365 {
		return BadRequest("expiry_days must be between 1 and 365")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	secret := auth.KeyPrefix + base64.RawURLEncoding.EncodeToString(b)
	k, err := a.st.CreateAPIKey(r.Context(), model.APIKey{
		ServiceAccountID: u.ID, Name: in.Name, LastChars: secret[len(secret)-4:], Scopes: slices.Compact(slices.Sorted(slices.Values(in.Scopes))),
		CreatedBy: p.Username, ExpiresAt: time.Now().Add(time.Duration(in.ExpiryDays) * 24 * time.Hour),
	}, auth.HashKey(secret))
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "api_key.create", fmt.Sprintf("service_account:%d", u.ID),
		map[string]any{"key": k.Name, "scopes": k.Scopes, "expires_at": k.ExpiresAt})
	k.Key = secret
	WriteJSON(w, http.StatusCreated, k)
	return nil
}

func (a *API) deleteKey(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	u, err := a.serviceAccount(r)
	if err != nil {
		return err
	}
	kid, err := PathID(r, "key_id")
	if err != nil {
		return err
	}
	if err := a.st.DeleteAPIKey(r.Context(), u.ID, kid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return NotFound("key not found")
		}
		return err
	}
	a.audit(r.Context(), p, "api_key.delete", fmt.Sprintf("service_account:%d", u.ID), map[string]any{"key_id": kid})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// listScopes handles GET /api-scopes.
func (a *API) listScopes(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	WriteJSON(w, http.StatusOK, map[string]any{"items": auth.ScopeCatalog()})
	return nil
}
