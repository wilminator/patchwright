// Package auth handles login (local, OIDC, later SAML), sessions, and
// role checks. Handlers read the caller with FromContext.
package auth

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/wilminator/patchwright/internal/model"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	// ServiceAdmin is the separate role for managing service accounts.
	ServiceAdmin bool
	UserID       int64
	Username     string
	Roles        []model.Role         // global roles
	GroupRoles   map[int64]model.Role // group id -> highest role on that group's servers
}

// Has reports whether the principal holds at least role r globally.
func (p Principal) Has(r model.Role) bool {
	for _, have := range p.Roles {
		if have.Rank() >= r.Rank() {
			return true
		}
	}
	return false
}

// HasAny reports whether the principal holds at least r globally or on
// any group. Used to decide whether a user may see a page at all; the
// handler then filters to servers they can access.
func (p Principal) HasAny(r model.Role) bool {
	if p.Has(r) {
		return true
	}
	for _, have := range p.GroupRoles {
		if have.Rank() >= r.Rank() {
			return true
		}
	}
	return false
}

// CanOnServer reports whether the principal holds at least r on a server
// that belongs to groupIDs (global roles always apply).
func (p Principal) CanOnServer(r model.Role, groupIDs []int64) bool {
	if p.Has(r) {
		return true
	}
	for _, g := range groupIDs {
		if have, ok := p.GroupRoles[g]; ok && have.Rank() >= r.Rank() {
			return true
		}
	}
	return false
}

type ctxKey struct{}

// WithPrincipal returns ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the request's principal, if authenticated.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// RequireServiceAdmin admits only service admins, and only with a login:
// an API key can never manage service accounts.
func RequireServiceAdmin(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok || IsKeyAuth(r.Context()) {
			WriteError(w, http.StatusUnauthorized, "unauthorized", "login required")
			return
		}
		if !p.ServiceAdmin {
			WriteError(w, http.StatusForbidden, "forbidden", "requires role service_admin")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Require wraps h so only principals with at least role r (globally, or on
// any group when anyGroup is true) reach it. Per-server checks happen in
// the handler with CanOnServer. Assumes the session middleware already ran.
func Require(r model.Role, h http.Handler) http.Handler { return require(r, false, h) }

// RequireAny is Require that also accepts a group-scoped role.
func RequireAny(r model.Role, h http.Handler) http.Handler { return require(r, true, h) }

func require(r model.Role, anyGroup bool, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p, ok := FromContext(req.Context())
		if !ok {
			WriteError(w, http.StatusUnauthorized, "unauthorized", "login required")
			return
		}
		allowed := p.Has(r)
		if anyGroup {
			allowed = p.HasAny(r)
		}
		if !allowed {
			WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(r))
			return
		}
		h.ServeHTTP(w, req)
	})
}

// WriteError writes the standard error body from docs/api.md.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}
