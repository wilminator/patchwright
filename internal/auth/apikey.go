package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// KeyPrefix starts every API key, so secret scanners and this middleware
// can recognise one. Other Bearer values (the certificate deploy token)
// are not ours to judge and pass through.
const KeyPrefix = "pwk_"

// HashKey is how a key secret is stored: plain SHA-256, enough for 256
// random bits.
func HashKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

type keyCtxKey struct{}
type bearerCtxKey struct{}

// IsBearerAuth reports whether the request used any bearer token (an API
// key or a person's command-line token) instead of the browser cookie.
func IsBearerAuth(ctx context.Context) bool {
	b, _ := ctx.Value(bearerCtxKey{}).(bool)
	return b
}

// IsKeyAuth reports whether the request was authenticated by an API key.
func IsKeyAuth(ctx context.Context) bool {
	_, ok := ctx.Value(keyCtxKey{}).([]string)
	return ok
}

// serveBearer authenticates "Authorization: Bearer pwk_..." requests. It
// returns true when it has already answered (key invalid, or the request
// is outside the key's scopes) or served the request.
func (s *Service) serveBearer(w http.ResponseWriter, r *http.Request, next http.Handler) bool {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok && strings.HasPrefix(secret, accessPrefix) {
		return s.serveUserToken(w, r, next, secret)
	}
	if !ok || !strings.HasPrefix(secret, KeyPrefix) {
		return false
	}
	k, err := s.store.LookupAPIKey(r.Context(), HashKey(secret))
	if err != nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API key")
		return true
	}
	u, err := s.store.GetUser(r.Context(), k.ServiceAccountID)
	if err != nil || u.Disabled || u.Source != "service" {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API key")
		return true
	}
	if !ScopeAllows(k.Scopes, r) {
		WriteError(w, http.StatusForbidden, "forbidden", "this API key's scopes do not allow "+r.Method+" "+r.URL.Path)
		return true
	}
	ctx := context.WithValue(context.WithValue(WithPrincipal(r.Context(), principalFor(u)), keyCtxKey{}, k.Scopes), bearerCtxKey{}, true)
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}

// serveUserToken authenticates a person's command-line access token. It
// acts as that person with their current roles and no scopes.
func (s *Service) serveUserToken(w http.ResponseWriter, r *http.Request, next http.Handler, secret string) bool {
	sess, err := s.store.LookupCLIAccess(r.Context(), HashKey(secret))
	if err != nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired access token: refresh it or sign in again")
		return true
	}
	u, err := s.store.GetUser(r.Context(), sess.UserID)
	if err != nil || u.Disabled || u.Source == "service" {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired access token")
		return true
	}
	ctx := context.WithValue(WithPrincipal(r.Context(), principalFor(u)), bearerCtxKey{}, true)
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}
