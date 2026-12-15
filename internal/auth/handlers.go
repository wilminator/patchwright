package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// minPasswordLen for local accounts. OWASP suggests 8 with MFA and 15
// without; 12 is a pragmatic middle until TOTP exists.
const minPasswordLen = 12

// Routes registers the auth, user and role-mapping endpoints under
// /api/v1 (docs/api.md). The caller wraps the whole mux in Middleware.
func (s *Service) Routes(mux *http.ServeMux) {
	const p = "/api/v1"
	mux.HandleFunc("POST "+p+"/auth/login", s.handleLogin)
	mux.Handle("POST "+p+"/auth/logout", authenticated(http.HandlerFunc(s.handleLogout)))
	mux.Handle("GET "+p+"/auth/me", authenticated(http.HandlerFunc(s.handleMe)))
	mux.HandleFunc("GET "+p+"/auth/providers", s.handleProviders)
	for name, prov := range s.providers {
		mux.HandleFunc("GET "+p+"/auth/"+name+"/login", s.handleSSOLogin(prov))
		mux.HandleFunc("GET "+p+"/auth/"+name+"/callback", s.handleSSOCallback(prov))
	}

	s.deviceRoutes(mux, p)

	admin := func(h http.HandlerFunc) http.Handler { return Require(model.RoleAdmin, h) }
	mux.Handle("GET "+p+"/users", admin(s.handleListUsers))
	mux.Handle("POST "+p+"/users", admin(s.handleCreateUser))
	mux.Handle("PATCH "+p+"/users/{id}", admin(s.handleUpdateUser))
	mux.Handle("DELETE "+p+"/users/{id}", admin(s.handleDeleteUser))
	mux.Handle("GET "+p+"/role-mappings", admin(s.handleListMappings))
	mux.Handle("PUT "+p+"/role-mappings", admin(s.handleReplaceMappings))
}

// authenticated admits any logged-in user, even one with no roles yet
// (e.g. an SSO user whose groups map to nothing), so they can see who
// they are and log out.
func authenticated(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := FromContext(r.Context()); !ok {
			WriteError(w, http.StatusUnauthorized, "unauthorized", "login required")
			return
		}
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decode reads a JSON body, rejecting unknown fields so typos like
// "role" instead of "roles" fail loudly instead of being ignored.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func (s *Service) storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		WriteError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		WriteError(w, http.StatusConflict, "conflict", "conflict")
	default:
		s.log.Error("store", "err", err)
		WriteError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// --- login / logout -------------------------------------------------------

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	key := limiterKey(strings.ToLower(in.Username), ip)
	if !s.limiter.Allowed(key) || !s.ipLimiter.Allowed(ip) {
		s.audit(ctx, in.Username, "auth.login_blocked", "", map[string]string{"ip": ip})
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many failed logins, try again later")
		return
	}
	fail := func(reason string) {
		s.limiter.Fail(key)
		s.ipLimiter.Fail(ip)
		s.audit(ctx, in.Username, "auth.login_failed", "", map[string]string{"ip": ip, "reason": reason})
		// One message for every failure so callers can't probe which
		// usernames exist or are disabled.
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid username or password")
	}
	u, hash, err := s.store.GetUserByUsername(ctx, in.Username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.storeError(w, err)
		return
	}
	if err != nil || u.Source != "local" || hash == "" {
		_, _ = VerifyPassword(in.Password, dummyHash) // equalize timing
		fail("unknown user")
		return
	}
	if ok, err := VerifyPassword(in.Password, hash); err != nil || !ok {
		fail("bad password")
		return
	}
	if u.Disabled {
		fail("disabled")
		return
	}
	if err := s.startSession(ctx, w, u); err != nil {
		s.storeError(w, err)
		return
	}
	s.limiter.Success(key)
	s.audit(ctx, u.Username, "auth.login", userTarget(u.ID), map[string]string{"ip": ip, "method": "local"})
	writeJSON(w, http.StatusOK, u)
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	if c, err := r.Cookie(SessionCookie); err == nil {
		if err := s.store.DeleteSession(r.Context(), hashSessionID(c.Value)); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.storeError(w, err)
			return
		}
	}
	s.clearSessionCookie(w)
	s.audit(r.Context(), p.Username, "auth.logout", userTarget(p.UserID), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	u, err := s.store.GetUser(r.Context(), p.UserID)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Service) handleProviders(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"local": true}
	if p, ok := s.providers["oidc"]; ok {
		out["oidc"] = map[string]any{"enabled": true, "name": p.DisplayName()}
	} else {
		out["oidc"] = map[string]any{"enabled": false}
	}
	writeJSON(w, http.StatusOK, out)
}

// --- SSO ------------------------------------------------------------------

func (s *Service) handleSSOLogin(p Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := p.BeginLogin(w, r, safeReturnTo(r.URL.Query().Get("return_to"))); err != nil {
			s.log.Error("sso begin", "provider", p.Name(), "err", err)
			http.Redirect(w, r, "/login?error=sso_unavailable", http.StatusFound)
		}
	}
}

// handleSSOCallback finishes an SSO login. Errors redirect to the login
// page with a short code rather than returning JSON, because this URL is
// opened by the browser, not by the web app's fetch calls. Details go to
// the server log and audit trail, not to the user.
func (s *Service) handleSSOCallback(p Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		ip := clientIP(r)
		failed := func(subject string, err error) {
			s.log.Warn("sso login failed", "provider", p.Name(), "err", err)
			s.audit(ctx, subject, "auth.login_failed", "", map[string]string{"ip": ip, "method": p.Name(), "reason": err.Error()})
			http.Redirect(w, r, "/login?error=sso_failed", http.StatusFound)
		}
		id, returnTo, err := p.CompleteLogin(w, r)
		if err != nil {
			failed("", err)
			return
		}
		u, err := s.externalLogin(ctx, p.Name(), id)
		if err != nil {
			failed(id.Username, err)
			return
		}
		if err := s.startSession(ctx, w, u); err != nil {
			failed(u.Username, err)
			return
		}
		s.audit(ctx, u.Username, "auth.login", userTarget(u.ID), map[string]any{
			"ip": ip, "method": p.Name(), "roles": u.Roles, "group_roles": u.GroupRoles,
		})
		http.Redirect(w, r, safeReturnTo(returnTo), http.StatusFound)
	}
}

// --- users ----------------------------------------------------------------

func validRoles(roles []model.Role) bool {
	for _, r := range roles {
		if !r.Valid() {
			return false
		}
	}
	return true
}

func validBindings(b []model.RoleBinding) bool {
	for _, x := range b {
		if x.Role.Rank() == 0 {
			return false
		}
	}
	return true
}

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Service) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	// Service accounts are managed on their own page and endpoints.
	people := []model.User{}
	for _, u := range users {
		if u.Source != "service" {
			people = append(people, u)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": people})
}

func (s *Service) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username    string              `json:"username"`
		DisplayName string              `json:"display_name"`
		Email       string              `json:"email"`
		Password    string              `json:"password"`
		Roles       []model.Role        `json:"roles"`
		GroupRoles  []model.RoleBinding `json:"group_roles"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if !mayGrantServiceAdmin(r, in.Roles) {
		WriteError(w, http.StatusForbidden, "forbidden", "only a service admin can grant the service_admin role")
		return
	}
	switch {
	case in.Username == "":
		WriteError(w, http.StatusBadRequest, "bad_request", "username is required")
		return
	case len(in.Password) < minPasswordLen:
		WriteError(w, http.StatusBadRequest, "bad_request", "password must be at least "+strconv.Itoa(minPasswordLen)+" characters")
		return
	case !validRoles(in.Roles) || !validBindings(in.GroupRoles):
		WriteError(w, http.StatusBadRequest, "bad_request", "unknown role")
		return
	}
	if in.Roles == nil {
		in.Roles = []model.Role{}
	}
	hash, err := HashPassword(in.Password)
	if err != nil {
		s.storeError(w, err)
		return
	}
	ctx := r.Context()
	u, err := s.store.CreateUser(ctx, model.User{
		Username: in.Username, DisplayName: in.DisplayName, Email: in.Email,
		Source: "local", Roles: in.Roles,
	}, hash)
	if err != nil {
		s.storeError(w, err)
		return
	}
	if in.GroupRoles != nil {
		if err := s.store.SetUserGroupRoles(ctx, u.ID, in.GroupRoles); err != nil {
			s.storeError(w, err)
			return
		}
		if u, err = s.store.GetUser(ctx, u.ID); err != nil {
			s.storeError(w, err)
			return
		}
	}
	p, _ := FromContext(ctx)
	s.audit(ctx, p.Username, "user.create", userTarget(u.ID), map[string]any{
		"username": u.Username, "roles": u.Roles, "group_roles": u.GroupRoles,
	})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Service) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		WriteError(w, http.StatusBadRequest, "bad_request", "bad user id")
		return
	}
	var in struct {
		DisplayName *string              `json:"display_name"`
		Email       *string              `json:"email"`
		Password    *string              `json:"password"`
		Roles       *[]model.Role        `json:"roles"`
		GroupRoles  *[]model.RoleBinding `json:"group_roles"`
		Disabled    *bool                `json:"disabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	p, _ := FromContext(ctx)
	u, err := s.store.GetUser(ctx, id)
	if err == nil && u.Source == "service" {
		WriteError(w, http.StatusNotFound, "not_found", "user not found") // see /service-accounts
		return
	}
	if err != nil {
		s.storeError(w, err)
		return
	}
	// Guard rails so an admin can't lock themselves out by accident.
	if id == p.UserID {
		if in.Disabled != nil && *in.Disabled {
			WriteError(w, http.StatusBadRequest, "bad_request", "you cannot disable your own account")
			return
		}
		if in.Roles != nil && !hasRole(*in.Roles, model.RoleAdmin) && hasRole(u.Roles, model.RoleAdmin) {
			WriteError(w, http.StatusBadRequest, "bad_request", "you cannot remove your own admin role")
			return
		}
	}
	changed := []string{}
	if in.DisplayName != nil {
		u.DisplayName = *in.DisplayName
		changed = append(changed, "display_name")
	}
	if in.Email != nil {
		u.Email = *in.Email
		changed = append(changed, "email")
	}
	if in.Disabled != nil {
		u.Disabled = *in.Disabled
		changed = append(changed, "disabled")
	}
	if in.Roles != nil {
		if !validRoles(*in.Roles) {
			WriteError(w, http.StatusBadRequest, "bad_request", "unknown role")
			return
		}
		if hasRole(*in.Roles, model.RoleServiceAdmin) != hasRole(u.Roles, model.RoleServiceAdmin) && !mayGrantServiceAdmin(r, []model.Role{model.RoleServiceAdmin}) {
			WriteError(w, http.StatusForbidden, "forbidden", "only a service admin can grant or remove the service_admin role")
			return
		}
		u.Roles = append([]model.Role{}, *in.Roles...)
		changed = append(changed, "roles")
	}
	if in.GroupRoles != nil && !validBindings(*in.GroupRoles) {
		WriteError(w, http.StatusBadRequest, "bad_request", "unknown role")
		return
	}
	var newHash string
	if in.Password != nil {
		if u.Source != "local" {
			WriteError(w, http.StatusBadRequest, "bad_request", "only local users have passwords")
			return
		}
		if len(*in.Password) < minPasswordLen {
			WriteError(w, http.StatusBadRequest, "bad_request", "password must be at least "+strconv.Itoa(minPasswordLen)+" characters")
			return
		}
		if newHash, err = HashPassword(*in.Password); err != nil {
			s.storeError(w, err)
			return
		}
		changed = append(changed, "password")
	}

	if u, err = s.store.UpdateUser(ctx, u); err != nil {
		s.storeError(w, err)
		return
	}
	if newHash != "" {
		if err := s.store.SetPassword(ctx, id, newHash); err != nil {
			s.storeError(w, err)
			return
		}
		// A password change is how a stolen login gets cut off, so every
		// session and command-line token of that user ends with it.
		if rv, ok := s.store.(sessionRevoker); ok {
			if err := rv.DeleteUserSessions(ctx, id); err != nil {
				s.log.Error("revoke sessions after password change", "user", id, "err", err)
			}
		}
	}
	if in.GroupRoles != nil {
		if err := s.store.SetUserGroupRoles(ctx, id, *in.GroupRoles); err != nil {
			s.storeError(w, err)
			return
		}
		changed = append(changed, "group_roles")
	}
	if u, err = s.store.GetUser(ctx, id); err != nil {
		s.storeError(w, err)
		return
	}
	// Note: for SSO users, roles set here are overwritten at their next
	// login, because the IdP is the source of truth for them.
	s.audit(ctx, p.Username, "user.update", userTarget(id), map[string]any{
		"changed": changed, "roles": u.Roles, "group_roles": u.GroupRoles, "disabled": u.Disabled,
	})
	writeJSON(w, http.StatusOK, u)
}

// mayGrantServiceAdmin reports whether the caller may hand out roles: the
// service_admin role is a separate duty (it manages service accounts and
// their API keys), so a plain admin must not be able to give it to
// themselves or anyone else.
func mayGrantServiceAdmin(r *http.Request, roles []model.Role) bool {
	if !hasRole(roles, model.RoleServiceAdmin) {
		return true
	}
	p, _ := FromContext(r.Context())
	return p.ServiceAdmin
}

// sessionRevoker is implemented by the Postgres store; fakes without it
// simply skip revocation.
type sessionRevoker interface {
	DeleteUserSessions(ctx context.Context, userID int64) error
}

func hasRole(roles []model.Role, r model.Role) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

func (s *Service) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		WriteError(w, http.StatusBadRequest, "bad_request", "bad user id")
		return
	}
	ctx := r.Context()
	p, _ := FromContext(ctx)
	if id == p.UserID {
		WriteError(w, http.StatusBadRequest, "bad_request", "you cannot delete your own account")
		return
	}
	if u, err := s.store.GetUser(ctx, id); err == nil && u.Source == "service" {
		WriteError(w, http.StatusNotFound, "not_found", "user not found") // see /service-accounts
		return
	}
	if err := s.store.DeleteUser(ctx, id); err != nil {
		s.storeError(w, err)
		return
	}
	s.audit(ctx, p.Username, "user.delete", userTarget(id), nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- role mappings ----------------------------------------------------------

// handleListMappings returns the editable (database) mappings. Mappings
// from the config file are applied too but are not listed or editable here.
func (s *Service) handleListMappings(w http.ResponseWriter, r *http.Request) {
	m, err := s.store.ListRoleMappings(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if m == nil {
		m = []model.RoleMapping{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": m})
}

// serviceAdminMappings returns a canonical text of the service_admin
// mappings in m (claim value and scope, sorted), for comparing two lists.
func serviceAdminMappings(m []model.RoleMapping) string {
	var parts []string
	for _, x := range m {
		if x.Role == model.RoleServiceAdmin {
			parts = append(parts, x.Provider+"\x00"+strings.TrimSpace(x.ClaimValue)+"\x00"+x.Scope)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func (s *Service) handleReplaceMappings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Items []model.RoleMapping `json:"items"`
	}
	if !decode(w, r, &in) {
		return
	}
	for i := range in.Items {
		m := &in.Items[i]
		if m.Provider == "" {
			m.Provider = "oidc"
		}
		m.ClaimValue = strings.TrimSpace(m.ClaimValue)
		switch {
		case m.ClaimValue == "":
			WriteError(w, http.StatusBadRequest, "bad_request", "claim_value is required")
			return
		case !m.Role.Valid():
			WriteError(w, http.StatusBadRequest, "bad_request", "unknown role "+strconv.Quote(string(m.Role)))
			return
		case m.Scope != "" && (!strings.HasPrefix(m.Scope, "group:") || len(m.Scope) == len("group:")):
			WriteError(w, http.StatusBadRequest, "bad_request", `scope must be "" or "group:<name>"`)
			return
		}
	}
	if in.Items == nil {
		in.Items = []model.RoleMapping{}
	}
	ctx := r.Context()
	// Like a user's roles, service_admin mappings are a separate duty: only
	// a service admin may add, change or remove them, or a plain admin could
	// map a group they belong to and give themselves the role.
	if p, _ := FromContext(ctx); !p.ServiceAdmin {
		cur, err := s.store.ListRoleMappings(ctx)
		if err != nil {
			s.storeError(w, err)
			return
		}
		if serviceAdminMappings(cur) != serviceAdminMappings(in.Items) {
			WriteError(w, http.StatusForbidden, "forbidden", "only a service admin can add, change or remove service_admin mappings")
			return
		}
	}
	out, err := s.store.ReplaceRoleMappings(ctx, in.Items)
	if err != nil {
		s.storeError(w, err)
		return
	}
	if out == nil {
		out = []model.RoleMapping{}
	}
	p, _ := FromContext(ctx)
	s.audit(ctx, p.Username, "role_mappings.replace", "role_mappings", map[string]any{"items": out})
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}
