package api

import (
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

func TestServiceAccountsNeedServiceAdmin(t *testing.T) {
	f := newFixture()
	plainAdmin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	for _, p := range []*auth.Principal{&plainAdmin, &viewer} {
		if code := f.do(t, p, "GET", "/api/v1/service-accounts", nil, nil); code != 403 {
			t.Fatalf("%s: %d", p.Username, code)
		}
	}
	if code := f.do(t, nil, "GET", "/api/v1/service-accounts", nil, nil); code != 401 {
		t.Fatalf("anonymous: %d", code)
	}
}

func TestServiceAccountLifecycle(t *testing.T) {
	f := newFixture()
	sa := auth.Principal{Username: "sam", ServiceAdmin: true, Roles: []model.Role{model.RoleOperator}, GroupRoles: map[int64]model.Role{1: model.RoleAdmin}}
	var acct ServiceAccount
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", map[string]any{"name": "Bad Name"}, nil); code != 400 {
		t.Fatalf("bad name: %d", code)
	}
	// Cannot grant more than you hold: sam is operator globally.
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", map[string]any{"name": "ci", "roles": []string{"admin"}}, nil); code != 403 {
		t.Fatalf("escalation: %d", code)
	}
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", map[string]any{"name": "ci", "roles": []string{"service_admin"}}, nil); code != 400 {
		t.Fatalf("service_admin on an account: %d", code)
	}
	gid := int64(2)
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", map[string]any{"name": "ci", "group_roles": []model.RoleBinding{{GroupID: &gid, Role: model.RoleAdmin}}}, nil); code != 403 {
		t.Fatalf("group escalation (sam is only operator on group 2): %d", code)
	}
	g1 := int64(1)
	body := map[string]any{"name": "ci", "description": "CI", "roles": []string{"viewer"}, "group_roles": []model.RoleBinding{{GroupID: &g1, Role: model.RoleAdmin}}}
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", body, &acct); code != 201 || acct.Name != "ci" || acct.ID == 0 {
		t.Fatalf("create %d %+v", code, acct)
	}
	if code := f.do(t, &sa, "POST", "/api/v1/service-accounts", body, nil); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	base := "/api/v1/service-accounts/" + strings.TrimSpace(itoa(acct.ID))

	if code := f.do(t, &sa, "POST", base+"/keys", map[string]any{"name": "k"}, nil); code != 400 {
		t.Fatalf("scopes are required: %d", code)
	}
	if code := f.do(t, &sa, "POST", base+"/keys", map[string]any{"name": "k", "scopes": []string{"users:read"}}, nil); code != 400 {
		t.Fatalf("unknown scope: %d", code)
	}
	var key model.APIKey
	if code := f.do(t, &sa, "POST", base+"/keys", map[string]any{"name": "ci key", "scopes": []string{"servers:read", "jobs:write", "servers:read"}}, &key); code != 201 {
		t.Fatalf("create key %d", code)
	}
	if !strings.HasPrefix(key.Key, "pwk_") || len(key.Scopes) != 2 || key.CreatedBy != "sam" {
		t.Fatalf("key %+v", key)
	}
	var list itemsResp[ServiceAccount]
	f.do(t, &sa, "GET", "/api/v1/service-accounts", nil, &list)
	if len(list.Items) != 1 || len(list.Items[0].Keys) != 1 || list.Items[0].Keys[0].Key != "" {
		t.Fatalf("list %+v", list.Items)
	}
	var upd ServiceAccount
	if code := f.do(t, &sa, "PATCH", base, map[string]any{"disabled": true}, &upd); code != 200 || !upd.Disabled {
		t.Fatalf("disable %d %+v", code, upd)
	}
	if code := f.do(t, &sa, "PATCH", base, map[string]any{"name": "other"}, nil); code != 400 {
		t.Fatalf("rename: %d", code)
	}
	var scopes itemsResp[string]
	if code := f.do(t, &sa, "GET", "/api/v1/api-scopes", nil, &scopes); code != 200 || len(scopes.Items) < 10 {
		t.Fatalf("scopes %d", code)
	}
	if code := f.do(t, &sa, "DELETE", base+"/keys/"+itoa(key.ID), nil, nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code := f.do(t, &sa, "DELETE", base+"/keys/"+itoa(key.ID), nil, nil); code != 404 {
		t.Fatalf("revoke again: %d", code)
	}
	if code := f.do(t, &sa, "DELETE", base, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := f.do(t, &sa, "DELETE", base, nil, nil); code != 404 {
		t.Fatalf("delete again: %d", code)
	}
	last := f.st.audits[len(f.st.audits)-1]
	if last.Action != "service_account.delete" {
		t.Fatalf("audit %+v", last)
	}
}
