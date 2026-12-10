package auth

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected PHC string %q", h)
	}
	if ok, err := VerifyPassword("correct horse battery staple", h); !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
	if ok, _ := VerifyPassword("wrong", h); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("salt not random")
	}
	for _, bad := range []string{"", "plain", "$argon2i$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA", "$argon2id$v=19$m=x$c2FsdA$aGFzaA", "$argon2id$v=19$m=1,t=1,p=1$!!$aGFzaA"} {
		if _, err := VerifyPassword("x", bad); err == nil {
			t.Errorf("malformed %q accepted", bad)
		}
	}
	// Parameters are read from the hash, so cheaper/older hashes still verify.
	cheap := "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$"
	if _, err := VerifyPassword("x", cheap); err == nil {
		t.Error("empty hash accepted")
	}
}

func TestLoginLimiter(t *testing.T) {
	l := newLoginLimiter(3, time.Minute)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	k := limiterKey("bob", "1.2.3.4")
	for i := 0; i < 3; i++ {
		if !l.Allowed(k) {
			t.Fatalf("blocked after %d", i)
		}
		l.Fail(k)
	}
	if l.Allowed(k) {
		t.Fatal("not blocked after 3 failures")
	}
	if !l.Allowed(limiterKey("bob", "5.6.7.8")) {
		t.Fatal("other IP blocked")
	}
	now = now.Add(2 * time.Minute)
	if !l.Allowed(k) {
		t.Fatal("still blocked after window")
	}
	l.Fail(k)
	l.Success(k)
	if _, ok := l.fails[k]; ok {
		t.Fatal("success did not reset")
	}
}

func TestClaimValues(t *testing.T) {
	var claims map[string]any
	_ = json.Unmarshal([]byte(`{
		"groups": ["a", "b", 3, true, {"x":1}],
		"role": "admin-group",
		"empty": "",
		"num": 42,
		"realm_access": {"roles": ["kc-admin"]},
		"https://example.com/roles": ["dotted-key"],
		"deep": {"a": {"b": "c"}},
		"obj": {"k": "v"}
	}`), &claims)
	cases := []struct {
		path  string
		want  []string
		found bool
	}{
		{"groups", []string{"a", "b", "3", "true"}, true},
		{"role", []string{"admin-group"}, true},
		{"empty", nil, true},
		{"num", []string{"42"}, true},
		{"realm_access.roles", []string{"kc-admin"}, true},
		{"https://example.com/roles", []string{"dotted-key"}, true},
		{"deep.a.b", []string{"c"}, true},
		{"obj", nil, true},
		{"missing", nil, false},
		{"realm_access.missing", nil, false},
		{"role.sub", nil, false},
	}
	for _, c := range cases {
		got, found := claimValues(claims, c.path)
		if !reflect.DeepEqual(got, c.want) || found != c.found {
			t.Errorf("%s: got %v,%v want %v,%v", c.path, got, found, c.want, c.found)
		}
	}
	if got, _ := claimValues(map[string]any{"g": []string{"x"}}, "g"); !reflect.DeepEqual(got, []string{"x"}) {
		t.Errorf("[]string: %v", got)
	}
}

func i64(v int64) *int64 { return &v }

func TestMapRoles(t *testing.T) {
	groups := []model.Group{{ID: 7, Name: "web-prod"}, {ID: 9, Name: "db"}}
	mappings := []model.RoleMapping{
		{Provider: "oidc", ClaimValue: "patch-admins", Role: model.RoleAdmin},
		{Provider: "oidc", ClaimValue: "patch-viewers", Role: model.RoleViewer},
		{Provider: "", ClaimValue: "everyone", Role: model.RoleViewer}, // config mapping, any provider
		{Provider: "saml", ClaimValue: "patch-admins", Role: model.RoleOperator},
		{Provider: "oidc", ClaimValue: "web-ops", Role: model.RoleOperator, Scope: "group:web-prod"},
		{Provider: "oidc", ClaimValue: "web-view", Role: model.RoleViewer, Scope: "group:web-prod"},
		{Provider: "oidc", ClaimValue: "web-admin", Role: model.RoleAdmin, Scope: "group:web-prod"},
		{Provider: "oidc", ClaimValue: "db-view", Role: model.RoleViewer, Scope: "group:db"},
		{Provider: "oidc", ClaimValue: "ghost", Role: model.RoleViewer, Scope: "group:nope"},
		{Provider: "oidc", ClaimValue: "bogus", Role: "superuser"},
	}
	cases := []struct {
		name       string
		claims     []string
		roles      []model.Role
		groupRoles []model.RoleBinding
		unknown    []string
	}{
		{"none", nil, nil, nil, nil},
		{"no match", []string{"random"}, nil, nil, nil},
		{"global admin", []string{"patch-admins"}, []model.Role{model.RoleAdmin}, nil, nil},
		{"dedupe global", []string{"patch-viewers", "everyone"}, []model.Role{model.RoleViewer}, nil, nil},
		{"group highest wins", []string{"web-view", "web-ops"}, nil,
			[]model.RoleBinding{{Role: model.RoleOperator, GroupID: i64(7)}}, nil},
		{"group order independent", []string{"web-admin", "web-view"}, nil,
			[]model.RoleBinding{{Role: model.RoleAdmin, GroupID: i64(7)}}, nil},
		{"mixed", []string{"everyone", "web-ops", "db-view"}, []model.Role{model.RoleViewer},
			[]model.RoleBinding{{Role: model.RoleOperator, GroupID: i64(7)}, {Role: model.RoleViewer, GroupID: i64(9)}}, nil},
		{"unknown group", []string{"ghost"}, nil, nil, []string{"nope"}},
		{"invalid role ignored", []string{"bogus"}, nil, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			roles, gr, unk := mapRoles("oidc", mappings, c.claims, groups)
			if !reflect.DeepEqual(roles, c.roles) || !reflect.DeepEqual(gr, c.groupRoles) || !reflect.DeepEqual(unk, c.unknown) {
				t.Errorf("got %v %v %v", roles, gr, unk)
			}
		})
	}
	// Provider filter: the saml mapping applies only to saml.
	roles, _, _ := mapRoles("saml", mappings, []string{"patch-admins"}, groups)
	if !reflect.DeepEqual(roles, []model.Role{model.RoleOperator}) {
		t.Errorf("saml: %v", roles)
	}
}

func TestPrincipalFor(t *testing.T) {
	p := principalFor(model.User{
		ID: 1, Username: "u",
		Roles: []model.Role{model.RoleViewer, "junk"},
		GroupRoles: []model.RoleBinding{
			{Role: model.RoleOperator, GroupID: i64(3)},
			{Role: model.RoleViewer, GroupID: i64(3)},
			{Role: model.RoleAdmin, GroupID: i64(4)},
			{Role: model.RoleOperator}, // nil group = global
		},
	})
	if !reflect.DeepEqual(p.Roles, []model.Role{model.RoleViewer, model.RoleOperator}) {
		t.Errorf("roles %v", p.Roles)
	}
	if p.GroupRoles[3] != model.RoleOperator || p.GroupRoles[4] != model.RoleAdmin {
		t.Errorf("group roles %v", p.GroupRoles)
	}
}

func TestSafeReturnTo(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "/",
		"/servers?x=1":     "/servers?x=1",
		"//evil.com":       "/",
		"/\\evil.com":      "/",
		"https://evil.com": "/",
		"/a\r\nSet-Cookie": "/",
	} {
		if got := safeReturnTo(in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}
