package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func (f *fakeStore) LookupAPIToken(_ context.Context, hash string) (model.APIToken, error) {
	t, ok := f.tokens[hash]
	if !ok || !t.ExpiresAt.After(time.Now()) {
		return model.APIToken{}, store.ErrNotFound
	}
	return t, nil
}

func TestBearerToken(t *testing.T) {
	e := newEnv(t, Config{})
	admin, _, err := e.st.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	e.st.tokens = map[string]model.APIToken{
		HashToken("pwt_good"):  {UserID: admin.ID, Scopes: []string{model.ScopeBundlesRead}, ExpiresAt: time.Now().Add(time.Hour)},
		HashToken("pwt_old"):   {UserID: admin.ID, Scopes: []string{model.ScopeBundlesRead}, ExpiresAt: time.Now().Add(-time.Hour)},
		HashToken("pwt_noscp"): {UserID: admin.ID, ExpiresAt: time.Now().Add(time.Hour)},
	}
	mux := http.NewServeMux()
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, has := FromContext(r.Context())
		if !has || !p.Has(model.RoleAdmin) || !IsTokenAuth(r.Context()) {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	})
	mux.Handle("/api/v1/error-bundles", ok)
	mux.Handle("/api/v1/error-bundles/3", ok)
	mux.Handle("/api/v1/servers", ok)
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	h := e.svc.Middleware(mux)
	do := func(method, path, authz string) int {
		req := httptest.NewRequest(method, path, nil)
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	cases := []struct {
		method, path, authz string
		want                int
	}{
		{"GET", "/api/v1/error-bundles", "Bearer pwt_good", 204},
		{"GET", "/api/v1/error-bundles/3", "Bearer pwt_good", 204},
		{"GET", "/api/v1/servers", "Bearer pwt_good", 403},
		{"POST", "/api/v1/error-bundles", "Bearer pwt_good", 403},
		{"GET", "/api/v1/error-bundles", "Bearer pwt_old", 401},
		{"GET", "/api/v1/error-bundles", "Bearer pwt_unknown", 401},
		{"GET", "/api/v1/error-bundles", "Bearer pwt_noscp", 403},
		{"GET", "/other", "Bearer notours", 299}, // other bearer schemes pass through
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.authz); got != c.want {
			t.Errorf("%s %s %s: %d, want %d", c.method, c.path, c.authz, got, c.want)
		}
	}
}
