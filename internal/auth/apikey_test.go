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

func (f *fakeStore) LookupAPIKey(_ context.Context, hash string) (model.APIKey, error) {
	k, ok := f.keys[hash]
	if !ok || !k.ExpiresAt.After(time.Now()) {
		return model.APIKey{}, store.ErrNotFound
	}
	return k, nil
}

func TestScopeAllows(t *testing.T) {
	cases := []struct {
		scopes []string
		method string
		path   string
		want   bool
	}{
		{[]string{"servers:read"}, "GET", "/api/v1/servers/3", true},
		{[]string{"servers:read"}, "POST", "/api/v1/servers/3/scan", false},
		{[]string{"servers:write"}, "POST", "/api/v1/servers/3/scan", true},
		{[]string{"servers:write"}, "GET", "/api/v1/servers", true}, // write includes read
		{[]string{"servers:read"}, "GET", "/api/v1/jobs", false},
		{[]string{"all:read"}, "GET", "/api/v1/jobs", true},
		{[]string{"all:read"}, "DELETE", "/api/v1/jobs/1", false},
		{[]string{"all:write", "all:read"}, "DELETE", "/api/v1/groups/1", true},
		// Identity and login areas are never open to keys, even with all:*.
		{[]string{"all:write", "all:read"}, "GET", "/api/v1/users", false},
		{[]string{"all:write", "all:read"}, "POST", "/api/v1/service-accounts", false},
		{[]string{"all:write", "all:read"}, "GET", "/api/v1/auth/me", false},
		{[]string{"all:write", "all:read"}, "GET", "/api/v1/tls/certificate", false},
		{[]string{"all:write", "all:read"}, "GET", "/healthz", false},
		{[]string{"error-bundles:read"}, "GET", "/api/v1/error-bundles/7", true},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		if got := ScopeAllows(c.scopes, r); got != c.want {
			t.Errorf("%v %s %s = %v, want %v", c.scopes, c.method, c.path, got, c.want)
		}
	}
	for _, s := range ScopeCatalog() {
		if !ValidScope(s) {
			t.Errorf("catalog scope %q invalid", s)
		}
	}
	if ValidScope("users:read") || ValidScope("servers") {
		t.Error("bad scope accepted")
	}
}

func TestBearerKey(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := context.Background()
	acct, err := e.st.CreateUser(ctx, model.User{Username: "svc:ci", Source: "service", Roles: []model.Role{model.RoleOperator}}, "")
	if err != nil {
		t.Fatal(err)
	}
	off, _ := e.st.CreateUser(ctx, model.User{Username: "svc:off", Source: "service", Roles: []model.Role{model.RoleOperator}, Disabled: true}, "")
	person, _, _ := e.st.GetUserByUsername(ctx, "admin")
	exp := time.Now().Add(time.Hour)
	e.st.keys = map[string]model.APIKey{
		HashKey("pwk_good"):   {ServiceAccountID: acct.ID, Scopes: []string{"servers:read"}, ExpiresAt: exp},
		HashKey("pwk_old"):    {ServiceAccountID: acct.ID, Scopes: []string{"servers:read"}, ExpiresAt: exp.Add(-2 * time.Hour)},
		HashKey("pwk_off"):    {ServiceAccountID: off.ID, Scopes: []string{"servers:read"}, ExpiresAt: exp},
		HashKey("pwk_person"): {ServiceAccountID: person.ID, Scopes: []string{"all:read"}, ExpiresAt: exp}, // a human is not a service account
		HashKey("pwk_none"):   {ServiceAccountID: acct.ID, ExpiresAt: exp},
	}
	mux := http.NewServeMux()
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, has := FromContext(r.Context())
		if !has || !p.Has(model.RoleOperator) || p.Has(model.RoleAdmin) || p.ServiceAdmin || !IsKeyAuth(r.Context()) {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	})
	mux.Handle("/api/v1/servers", ok)
	mux.Handle("/api/v1/jobs", ok)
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
		{"GET", "/api/v1/servers", "Bearer pwk_good", 204},
		{"GET", "/api/v1/jobs", "Bearer pwk_good", 403},
		{"POST", "/api/v1/servers", "Bearer pwk_good", 403},
		{"GET", "/api/v1/servers", "Bearer pwk_old", 401},
		{"GET", "/api/v1/servers", "Bearer pwk_unknown", 401},
		{"GET", "/api/v1/servers", "Bearer pwk_off", 401},
		{"GET", "/api/v1/servers", "Bearer pwk_person", 401},
		{"GET", "/api/v1/servers", "Bearer pwk_none", 403},
		{"GET", "/other", "Bearer notours", 299}, // other bearer schemes pass through
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.authz); got != c.want {
			t.Errorf("%s %s %s: %d, want %d", c.method, c.path, c.authz, got, c.want)
		}
	}
}

func TestServiceAdminRole(t *testing.T) {
	e := newEnv(t, Config{})
	ctx := context.Background()
	u, _, _ := e.st.GetUserByUsername(ctx, "admin")
	if p := principalFor(u); !p.ServiceAdmin || !p.Has(model.RoleAdmin) {
		t.Fatalf("bootstrap admin %+v", p)
	}
	// service_admin alone satisfies no ladder role, and admin alone is not a service admin.
	if p := principalFor(model.User{Roles: []model.Role{model.RoleServiceAdmin}}); !p.ServiceAdmin || p.Has(model.RoleViewer) || p.HasAny(model.RoleViewer) {
		t.Fatalf("service_admin only %+v", p)
	}
	if p := principalFor(model.User{Roles: []model.Role{model.RoleAdmin}}); p.ServiceAdmin {
		t.Fatalf("admin must not be service admin %+v", p)
	}
}
