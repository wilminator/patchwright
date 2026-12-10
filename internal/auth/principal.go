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
	UserID   int64
	Username string
	Roles    []model.Role
}

// Has reports whether the principal holds at least role r.
func (p Principal) Has(r model.Role) bool {
	for _, have := range p.Roles {
		if have.Rank() >= r.Rank() {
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

// Require wraps h so only principals with at least role r reach it.
// It assumes the session middleware already ran.
func Require(r model.Role, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p, ok := FromContext(req.Context())
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "login required")
			return
		}
		if !p.Has(r) {
			writeErr(w, http.StatusForbidden, "forbidden", "requires role "+string(r))
			return
		}
		h.ServeHTTP(w, req)
	})
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}
