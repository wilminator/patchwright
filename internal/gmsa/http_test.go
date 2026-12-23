package gmsa

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

func TestHTTP(t *testing.T) {
	s, _, core := setupSvc(t)
	cred, _ := core.CreateCredential(ctx, model.Credential{Name: "ad", AccountType: model.AccountWindowsLocal, WindowsAuth: model.WindowsNTLM, Username: "u"}, []byte("x"), []byte("y"))
	web, _ := core.CreateServer(ctx, model.Server{Name: "web01", Address: "web01.corp.example.com", Transports: []string{"winrm"}})
	mux := http.NewServeMux()
	(&API{S: s}).Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	op := auth.Principal{Username: "op", Roles: []model.Role{model.RoleOperator}}
	do := func(p auth.Principal, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	body := fmt.Sprintf(`{"name":"pwagent","credential_id":%d,"ldap":{"url":"ldaps://dc1"},"account_ou":%q,"group_ou":%q}`, cred.ID, testSrvOU, testGrpOU)
	if w := do(op, "POST", "/api/v1/gmsa", body); w.Code != http.StatusForbidden {
		t.Fatalf("operator created a profile: %d", w.Code)
	}
	w := do(admin, "POST", "/api/v1/gmsa", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var v accountView
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	base := fmt.Sprintf("/api/v1/gmsa/%d", v.ID)
	if w := do(op, "GET", base, ""); w.Code != http.StatusOK {
		t.Fatalf("operator read: %d", w.Code)
	}
	if w := do(admin, "POST", base+"/check", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("check: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "POST", base+"/provision", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"principal":"CORP\\pwagent$"`) {
		t.Fatalf("provision: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "POST", base+"/hosts", fmt.Sprintf(`{"server_id":%d}`, web.ID)); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"added":true`) {
		t.Fatalf("add host: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "GET", base, ""); !strings.Contains(w.Body.String(), "CN=WEB01") {
		t.Fatalf("hosts not listed: %s", w.Body)
	}
	if w := do(admin, "POST", base+"/teardown", ""); w.Code != http.StatusConflict {
		t.Fatalf("teardown with hosts: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "DELETE", fmt.Sprintf("%s/hosts/%d", base, web.ID), ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"removed":1`) {
		t.Fatalf("remove host: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "POST", base+"/teardown", `{"force":false}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"planned"`) {
		t.Fatalf("teardown: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "DELETE", base, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "GET", base, ""); w.Code != http.StatusNotFound {
		t.Fatalf("after delete: %d", w.Code)
	}
}
