package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

const adminPW = "admin-password-123"

// testEnv wires a Service over a fakeStore behind Middleware, like the
// real server does.
type testEnv struct {
	t   *testing.T
	st  *fakeStore
	svc *Service
	h   http.Handler
}

func newEnv(t *testing.T, cfg Config) *testEnv {
	t.Helper()
	st := newFakeStore()
	if cfg.BootstrapAdminPassword == "" {
		cfg.BootstrapAdminPassword = adminPW
	}
	svc, err := New(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Routes(mux)
	return &testEnv{t: t, st: st, svc: svc, h: svc.Middleware(mux)}
}

// do sends a request; cookie may be "" (none). State-changing requests
// get the CSRF header unless noCSRF is set.
func (e *testEnv) do(method, path, cookie, body string, noCSRF ...bool) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "10.0.0.1:5555"
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	}
	if len(noCSRF) == 0 || !noCSRF[0] {
		req.Header.Set(CSRFHeader, CSRFValue)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) login(user, pw string) string {
	e.t.Helper()
	rec := e.do("POST", "/api/v1/auth/login", "", `{"username":"`+user+`","password":"`+pw+`"}`)
	if rec.Code != 200 {
		e.t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				e.t.Fatalf("cookie flags: %+v", c)
			}
			return c.Value
		}
	}
	e.t.Fatal("no session cookie")
	return ""
}

func TestBootstrap(t *testing.T) {
	st := newFakeStore()
	svc, _ := New(st, Config{})
	pw, err := svc.Bootstrap(context.Background())
	if err != nil || len(pw) < 20 {
		t.Fatalf("pw=%q err=%v", pw, err)
	}
	u, hash, _ := st.GetUserByUsername(context.Background(), "admin")
	if !slices.Contains(u.Roles, model.RoleAdmin) || u.Source != "local" {
		t.Fatalf("admin user: %+v", u)
	}
	if ok, _ := VerifyPassword(pw, hash); !ok {
		t.Fatal("generated password does not verify")
	}
	// Second run is a no-op.
	if pw2, _ := svc.Bootstrap(context.Background()); pw2 != "" {
		t.Fatal("bootstrapped twice")
	}
	// Configured password is used and not returned.
	st2 := newFakeStore()
	svc2, _ := New(st2, Config{BootstrapAdminPassword: "from-config-123"})
	if pw, _ := svc2.Bootstrap(context.Background()); pw != "" {
		t.Fatal("configured password returned")
	}
	_, hash, _ = st2.GetUserByUsername(context.Background(), "admin")
	if ok, _ := VerifyPassword("from-config-123", hash); !ok {
		t.Fatal("configured password not used")
	}
}

func TestLoginMeLogout(t *testing.T) {
	e := newEnv(t, Config{})
	if rec := e.do("GET", "/api/v1/auth/me", "", ""); rec.Code != 401 {
		t.Fatalf("me without cookie: %d", rec.Code)
	}
	c := e.login("admin", adminPW)
	// The DB holds the hash, never the raw cookie value.
	if _, ok := e.st.sessions[c]; ok {
		t.Fatal("raw session id stored")
	}
	if _, ok := e.st.sessions[hashSessionID(c)]; !ok {
		t.Fatal("hashed session id not stored")
	}
	rec := e.do("GET", "/api/v1/auth/me", c, "")
	var u model.User
	_ = json.Unmarshal(rec.Body.Bytes(), &u)
	if rec.Code != 200 || u.Username != "admin" {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	// CSRF: POST with cookie but no header is refused.
	if rec := e.do("POST", "/api/v1/auth/logout", c, "", true); rec.Code != 403 {
		t.Fatalf("logout without CSRF header: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/logout", c, ""); rec.Code != 204 {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/auth/me", c, ""); rec.Code != 401 {
		t.Fatalf("me after logout: %d", rec.Code)
	}
	acts := e.st.auditActions()
	for _, want := range []string{"user.bootstrap", "auth.login", "auth.logout"} {
		if !slices.Contains(acts, want) {
			t.Errorf("missing audit %s in %v", want, acts)
		}
	}
}

func TestLoginFailuresAndRateLimit(t *testing.T) {
	e := newEnv(t, Config{})
	for i := 0; i < 5; i++ {
		if rec := e.do("POST", "/api/v1/auth/login", "", `{"username":"admin","password":"nope"}`); rec.Code != 401 {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	// Even the right password is refused once rate limited.
	if rec := e.do("POST", "/api/v1/auth/login", "", `{"username":"admin","password":"`+adminPW+`"}`); rec.Code != 429 {
		t.Fatalf("want 429, got %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/login", "", `{"username":"ghost","password":"x"}`); rec.Code != 401 {
		t.Fatalf("unknown user: %d", rec.Code)
	}
	if !slices.Contains(e.st.auditActions(), "auth.login_failed") {
		t.Fatal("no failure audit")
	}
}

func TestSessionExpiryAndDisabledUser(t *testing.T) {
	e := newEnv(t, Config{SessionTTL: time.Hour})
	c := e.login("admin", adminPW)
	e.svc.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if rec := e.do("GET", "/api/v1/auth/me", c, ""); rec.Code != 401 {
		t.Fatalf("expired: %d", rec.Code)
	}
	if len(e.st.sessions) != 0 {
		t.Fatal("expired session not deleted")
	}
	e.svc.now = time.Now
	c = e.login("admin", adminPW)
	u := e.st.users[1]
	u.Disabled = true
	e.st.users[1] = u
	if rec := e.do("GET", "/api/v1/auth/me", c, ""); rec.Code != 401 {
		t.Fatalf("disabled: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/login", "", `{"username":"admin","password":"`+adminPW+`"}`); rec.Code != 401 {
		t.Fatalf("disabled login: %d", rec.Code)
	}
}

func TestUserAdmin(t *testing.T) {
	e := newEnv(t, Config{})
	e.st.groups = []model.Group{{ID: 7, Name: "web-prod"}}
	admin := e.login("admin", adminPW)

	rec := e.do("POST", "/api/v1/users", admin, `{"username":"bob","password":"short","roles":["viewer"]}`)
	if rec.Code != 400 {
		t.Fatalf("short password: %d", rec.Code)
	}
	rec = e.do("POST", "/api/v1/users", admin, `{"username":"bob","password":"bob-password-1","roles":["root"]}`)
	if rec.Code != 400 {
		t.Fatalf("bad role: %d", rec.Code)
	}
	rec = e.do("POST", "/api/v1/users", admin, `{"username":"bob","password":"bob-password-1","roles":["viewer"],"group_roles":[{"role":"operator","group_id":7}]}`)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var bob model.User
	_ = json.Unmarshal(rec.Body.Bytes(), &bob)
	if len(bob.GroupRoles) != 1 || *bob.GroupRoles[0].GroupID != 7 {
		t.Fatalf("group roles: %+v", bob.GroupRoles)
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Fatal("password leaked in response")
	}
	if rec := e.do("POST", "/api/v1/users", admin, `{"username":"bob","password":"bob-password-1"}`); rec.Code != 409 {
		t.Fatalf("duplicate: %d", rec.Code)
	}

	// bob is a viewer: no access to admin endpoints.
	bc := e.login("bob", "bob-password-1")
	if rec := e.do("GET", "/api/v1/users", bc, ""); rec.Code != 403 {
		t.Fatalf("viewer list users: %d", rec.Code)
	}
	p, _ := e.svc.principalFromSession(context.Background(), bc)
	if p.GroupRoles[7] != model.RoleOperator {
		t.Fatalf("principal group roles: %+v", p)
	}

	rec = e.do("PATCH", "/api/v1/users/2", admin, `{"display_name":"Bob","roles":["operator"],"group_roles":[],"password":"new-password-12"}`)
	if rec.Code != 200 {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bob)
	if bob.DisplayName != "Bob" || bob.Roles[0] != model.RoleOperator || len(bob.GroupRoles) != 0 {
		t.Fatalf("patched: %+v", bob)
	}
	e.login("bob", "new-password-12")

	if rec := e.do("PATCH", "/api/v1/users/1", admin, `{"disabled":true}`); rec.Code != 400 {
		t.Fatalf("self-disable: %d", rec.Code)
	}
	if rec := e.do("PATCH", "/api/v1/users/1", admin, `{"roles":["viewer"]}`); rec.Code != 400 {
		t.Fatalf("self-demote: %d", rec.Code)
	}
	if rec := e.do("PATCH", "/api/v1/users/1", admin, `{"rolez":["viewer"]}`); rec.Code != 400 {
		t.Fatalf("unknown field: %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/users/1", admin, ""); rec.Code != 400 {
		t.Fatalf("self-delete: %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/users", admin, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items"`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("DELETE", "/api/v1/users/2", admin, ""); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/users/2", admin, ""); rec.Code != 404 {
		t.Fatalf("delete again: %d", rec.Code)
	}
	acts := e.st.auditActions()
	for _, want := range []string{"user.create", "user.update", "user.delete"} {
		if !slices.Contains(acts, want) {
			t.Errorf("missing audit %s", want)
		}
	}
}

func TestRoleMappingsAPI(t *testing.T) {
	e := newEnv(t, Config{})
	admin := e.login("admin", adminPW)
	if rec := e.do("PUT", "/api/v1/role-mappings", admin, `{"items":[{"claim_value":"x","role":"god"}]}`); rec.Code != 400 {
		t.Fatalf("bad role: %d", rec.Code)
	}
	if rec := e.do("PUT", "/api/v1/role-mappings", admin, `{"items":[{"claim_value":"x","role":"viewer","scope":"site:a"}]}`); rec.Code != 400 {
		t.Fatalf("bad scope: %d", rec.Code)
	}
	rec := e.do("PUT", "/api/v1/role-mappings", admin, `{"items":[{"claim_value":"admins","role":"admin"},{"claim_value":"web","role":"operator","scope":"group:web-prod"}]}`)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	if e.st.mappings[0].Provider != "oidc" {
		t.Fatal("provider not defaulted")
	}
	rec = e.do("GET", "/api/v1/role-mappings", admin, "")
	var out struct{ Items []model.RoleMapping }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Items) != 2 {
		t.Fatalf("get: %s", rec.Body)
	}
	if !slices.Contains(e.st.auditActions(), "role_mappings.replace") {
		t.Fatal("no audit")
	}
}

func TestProvidersEndpoint(t *testing.T) {
	e := newEnv(t, Config{})
	rec := e.do("GET", "/api/v1/auth/providers", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// One address trying a password on many different accounts is slowed down
// even though each single account stays under its own limit.
func TestLoginSprayingIsLimitedPerAddress(t *testing.T) {
	e := newEnv(t, Config{})
	blocked := false
	for i := 0; i < 80 && !blocked; i++ {
		body := `{"username":"user` + strconv.Itoa(i) + `","password":"Summer2026!"}`
		blocked = e.do("POST", "/api/v1/auth/login", "", body).Code == 429
	}
	if !blocked {
		t.Fatal("80 failed logins on 80 accounts from one address were never rate limited")
	}
}

// service_admin is a separate duty: a plain admin cannot grant it, to
// themselves or to anyone.
func TestPlainAdminCannotGrantServiceAdmin(t *testing.T) {
	e := newEnv(t, Config{})
	boot := e.login("admin", adminPW) // bootstrap admin holds service_admin
	if rec := e.do("POST", "/api/v1/users", boot, `{"username":"ann","password":"ann-password-1","roles":["admin"]}`); rec.Code != 201 {
		t.Fatalf("create plain admin: %d %s", rec.Code, rec.Body)
	}
	var ann model.User
	for _, u := range e.st.users {
		if u.Username == "ann" {
			ann = u
		}
	}
	annCookie := e.login("ann", "ann-password-1")
	if rec := e.do("POST", "/api/v1/users", annCookie, `{"username":"eve","password":"eve-password-1","roles":["service_admin"]}`); rec.Code != 403 {
		t.Fatalf("plain admin creating a service_admin: %d", rec.Code)
	}
	if rec := e.do("PATCH", "/api/v1/users/"+strconv.FormatInt(ann.ID, 10), annCookie, `{"roles":["admin","service_admin"]}`); rec.Code != 403 {
		t.Fatalf("plain admin granting themselves service_admin: %d", rec.Code)
	}
	if rec := e.do("PATCH", "/api/v1/users/"+strconv.FormatInt(ann.ID, 10), boot, `{"roles":["admin","service_admin"]}`); rec.Code != 200 {
		t.Fatalf("service admin granting service_admin: %d %s", rec.Code, rec.Body)
	}
}

// A service_admin role mapping is accepted, but only a service admin may add
// or remove it; a plain admin can still edit the other mappings.
func TestServiceAdminRoleMapping(t *testing.T) {
	e := newEnv(t, Config{})
	boot := e.login("admin", adminPW)
	body := `{"items":[{"claim_value":"AG - Patchwright Admin","role":"admin"},{"claim_value":"AG - Patchwright Admin","role":"service_admin"}]}`
	if rec := e.do("PUT", "/api/v1/role-mappings", boot, body); rec.Code != 200 {
		t.Fatalf("service admin saving a service_admin mapping: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/api/v1/users", boot, `{"username":"ann","password":"ann-password-1","roles":["admin"]}`); rec.Code != 201 {
		t.Fatalf("create plain admin: %d %s", rec.Code, rec.Body)
	}
	ann := e.login("ann", "ann-password-1")
	// Keeping the service_admin mapping while editing another one is fine.
	keep := `{"items":[{"claim_value":"AG - Patchwright Admin","role":"admin"},{"claim_value":"AG - Patchwright Admin","role":"service_admin"},{"claim_value":"viewers","role":"viewer"}]}`
	if rec := e.do("PUT", "/api/v1/role-mappings", ann, keep); rec.Code != 200 {
		t.Fatalf("plain admin editing other mappings: %d %s", rec.Code, rec.Body)
	}
	// Removing it, or adding another, is not.
	if rec := e.do("PUT", "/api/v1/role-mappings", ann, `{"items":[{"claim_value":"viewers","role":"viewer"}]}`); rec.Code != 403 {
		t.Fatalf("plain admin removing a service_admin mapping: %d", rec.Code)
	}
	add := `{"items":[{"claim_value":"AG - Patchwright Admin","role":"service_admin"},{"claim_value":"mine","role":"service_admin"}]}`
	if rec := e.do("PUT", "/api/v1/role-mappings", ann, add); rec.Code != 403 {
		t.Fatalf("plain admin adding a service_admin mapping: %d", rec.Code)
	}
}
