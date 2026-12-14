package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

// tokenPrefix marks Patchwright API tokens. Other Bearer values (the
// certificate deploy token) are not ours to judge and pass through.
const tokenPrefix = "pwt_"

// HashToken is how a token secret is stored: plain SHA-256, enough for 256
// random bits.
func HashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

type tokenCtxKey struct{}

// IsTokenAuth reports whether the request was authenticated by an API token.
func IsTokenAuth(ctx context.Context) bool {
	_, ok := ctx.Value(tokenCtxKey{}).([]string)
	return ok
}

// tokenRoutes lists, per scope, the read-only path prefixes a token with
// that scope may GET. Everything else is refused, whatever the owner's role.
var tokenRoutes = map[string][]string{
	model.ScopeBundlesRead: {"/api/v1/error-bundles"},
}

func tokenAllows(scopes []string, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	for _, sc := range scopes {
		for _, pre := range tokenRoutes[sc] {
			if r.URL.Path == pre || strings.HasPrefix(r.URL.Path, pre+"/") {
				return true
			}
		}
	}
	return false
}

// serveBearer authenticates "Authorization: Bearer pwt_..." requests. It
// returns true when it has already answered (token invalid, or the request
// is outside the token's scopes) or served the request.
func (s *Service) serveBearer(w http.ResponseWriter, r *http.Request, next http.Handler) bool {
	h := r.Header.Get("Authorization")
	secret, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || !strings.HasPrefix(secret, tokenPrefix) {
		return false
	}
	t, err := s.store.LookupAPIToken(r.Context(), HashToken(secret))
	if err != nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API token")
		return true
	}
	u, err := s.store.GetUser(r.Context(), t.UserID)
	if err != nil || u.Disabled {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API token")
		return true
	}
	if !tokenAllows(t.Scopes, r) {
		WriteError(w, http.StatusForbidden, "forbidden", "this API token's scopes do not allow "+r.Method+" "+r.URL.Path)
		return true
	}
	ctx := context.WithValue(WithPrincipal(r.Context(), principalFor(u)), tokenCtxKey{}, t.Scopes)
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}
