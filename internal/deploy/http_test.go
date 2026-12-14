package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

func apiCall(t *testing.T, mux *http.ServeMux, p auth.Principal, method, path string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if out != nil && rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, rec.Body)
		}
	}
	return rec.Code
}

func TestHTTPFlow(t *testing.T) {
	h := newHarness(2)
	gid := int64(1)
	h.inv.servers[1] = model.Server{ID: 1, GroupIDs: []int64{gid}}
	h.inv.servers[2] = model.Server{ID: 2, GroupIDs: []int64{2}}
	api := &Handler{Repo: h.repo, Orch: h.o, Inventory: h.inv, Now: func() time.Time {
		return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	}}
	mux := http.NewServeMux()
	api.Routes(mux)

	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewer := auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}
	scopedOp := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{gid: model.RoleOperator}}

	// Scripts: create, new version via PUT, read with versions.
	var s ValidationScript
	if c := apiCall(t, mux, viewer, "POST", "/api/v1/validation-scripts", map[string]any{"name": "x", "script": "true"}, nil); c != 403 {
		t.Fatalf("viewer create script: %d", c)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts", map[string]any{"name": "x", "script": "true"}, &s); c != 201 {
		t.Fatal(c)
	}
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/validation-scripts/1", map[string]any{"name": "x", "script": "exit 0"}, &s); c != 200 || s.Version != 2 {
		t.Fatal(c, s)
	}
	if c := apiCall(t, mux, viewer, "GET", "/api/v1/validation-scripts/1", nil, &s); c != 200 || len(s.Versions) != 2 {
		t.Fatal(c, s)
	}

	// Plans.
	var p DeploymentPlan
	plan := map[string]any{"name": "web", "target_server_ids": []int64{1, 2}, "validations": []map[string]int64{{"script_id": s.ID}}}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans", plan, &p); c != 201 || p.Reboot != RebootIfRequired {
		t.Fatal(c, p)
	}
	if c := apiCall(t, mux, admin, "PATCH", "/api/v1/deployment-plans/"+itoa(p.ID), map[string]any{"max_parallel": 1}, &p); c != 200 || p.MaxParallel != 1 || p.Name != "web" {
		t.Fatal(c, p)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans", map[string]any{"name": "bad", "reboot": "sometimes"}, nil); c != 400 {
		t.Fatal(c)
	}
	h.inv.deps = []model.RebootDependency{edge(1, 2), edge(2, 1)}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans", map[string]any{"name": "cyc", "target_server_ids": []int64{1, 2}}, nil); c != 409 {
		t.Fatalf("cycle: %d", c)
	}
	h.inv.deps = nil

	// Schedules: next_run_at is computed.
	var sc Schedule
	if c := apiCall(t, mux, admin, "POST", "/api/v1/schedules", map[string]any{"plan_id": p.ID, "name": "n", "cron": "0 2 * * *"}, &sc); c != 201 || sc.NextRunAt == nil {
		t.Fatal(c, sc)
	}
	if c := apiCall(t, mux, admin, "PATCH", "/api/v1/schedules/"+itoa(sc.ID), map[string]any{"enabled": false}, &sc); c != 200 || sc.NextRunAt != nil {
		t.Fatal(c, sc)
	}

	// Deployments: a group-scoped operator can't start a plan touching a
	// server outside their group; a viewer can't start at all.
	if c := apiCall(t, mux, viewer, "POST", "/api/v1/deployments", map[string]any{"plan_id": p.ID}, nil); c != 403 {
		t.Fatal(c)
	}
	if c := apiCall(t, mux, scopedOp, "POST", "/api/v1/deployments", map[string]any{"plan_id": p.ID}, nil); c != 403 {
		t.Fatal(c)
	}
	var d Deployment
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments", map[string]any{"plan_id": p.ID}, &d); c != 202 || d.Status != DeployPending {
		t.Fatal(c, d)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments/"+itoa(d.ID)+"/cancel", nil, &d); c != 200 || d.Status != DeployCancelling {
		t.Fatal(c, d)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments/"+itoa(d.ID)+"/cancel", nil, nil); c != 409 {
		t.Fatal(c)
	}
	var list struct{ Items []Deployment }
	if c := apiCall(t, mux, viewer, "GET", "/api/v1/deployments", nil, &list); c != 200 || len(list.Items) != 1 {
		t.Fatal(c, list)
	}
	if c := apiCall(t, mux, viewer, "GET", "/api/v1/deployments/"+itoa(d.ID), nil, &d); c != 200 || len(d.Servers) != 2 {
		t.Fatal(c, d)
	}
	if c := apiCall(t, mux, admin, "DELETE", "/api/v1/deployment-plans/"+itoa(p.ID), nil, nil); c != 204 {
		t.Fatal(c)
	}
}

func itoa(i int64) string { b, _ := json.Marshal(i); return string(b) }

type memParams struct{ m map[string]map[string]string }

func (p *memParams) key(scope string, id, sid int64) string {
	return scope + itoa(id) + "/" + itoa(sid)
}
func (p *memParams) GetScriptParams(_ context.Context, scope string, id, sid int64) (map[string]string, error) {
	return p.m[p.key(scope, id, sid)], nil
}
func (p *memParams) ListScriptParams(_ context.Context, scope string, id int64) (map[int64]map[string]string, error) {
	return map[int64]map[string]string{1: p.m[p.key(scope, id, 1)]}, nil
}
func (p *memParams) SetScriptParams(_ context.Context, scope string, id, sid int64, v map[string]string) error {
	p.m[p.key(scope, id, sid)] = v
	return nil
}

type fakeTester struct{ ran *ValidationRef }

func (f *fakeTester) ScriptSettings(_ context.Context, _ int64, s ValidationScript, given map[string]string) (map[string]string, string, error) {
	return given, s.Script, nil
}
func (f *fakeTester) RunHook(_ context.Context, _ int64, ref ValidationRef) (string, error) {
	f.ran = &ref
	return "ok", nil
}
func (f *fakeTester) HostState(context.Context, int64) (HostState, error) {
	return HostState{Services: []HostService{{Name: "sshd"}}, TCP: []int{22}}, nil
}

func TestHTTPScriptSettings(t *testing.T) {
	h := newHarness(1)
	h.inv.servers[1] = model.Server{ID: 1, OSFamily: "linux"}
	tester := &fakeTester{}
	api := &Handler{Repo: h.repo, Orch: h.o, Inventory: h.inv, Params: &memParams{m: map[string]map[string]string{}}, Tester: tester}
	mux := http.NewServeMux()
	api.Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewer := auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}

	script := "# @param SERVICES services \"Services\"\nSERVICES=''\ntrue\n"
	var s ValidationScript
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts", map[string]any{"name": "x", "script": script, "role": "validation"}, &s); c != 201 || len(s.Params) != 1 {
		t.Fatal(c, s)
	}
	sid := itoa(s.ID)
	// Group values: checked, then stored.
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/script-settings/group/5/"+sid, map[string]any{"params": map[string]string{"SERVICES": "a; b"}}, nil); c != 400 {
		t.Fatalf("bad service accepted: %d", c)
	}
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/script-settings/group/5/"+sid, map[string]any{"params": map[string]string{"NOPE": "a"}}, nil); c != 400 {
		t.Fatalf("unknown name accepted: %d", c)
	}
	if c := apiCall(t, mux, viewer, "PUT", "/api/v1/script-settings/group/5/"+sid, map[string]any{"params": map[string]string{}}, nil); c != 403 {
		t.Fatalf("viewer set: %d", c)
	}
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/script-settings/group/5/"+sid, map[string]any{"params": map[string]string{"SERVICES": "sshd, nginx"}}, nil); c != 200 {
		t.Fatal(c)
	}
	var list struct {
		Items []struct{ Params map[string]string }
	}
	if c := apiCall(t, mux, viewer, "GET", "/api/v1/script-settings/group/5", nil, &list); c != 200 || list.Items[0].Params["SERVICES"] != "sshd nginx" {
		t.Fatal(c, list)
	}
	// A plan's values are checked when the plan is saved.
	plan := map[string]any{"name": "p", "target_server_ids": []int64{1}, "validations": []map[string]any{{"script_id": s.ID, "params": map[string]string{"SERVICES": "x'y"}}}}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans", plan, nil); c != 400 {
		t.Fatalf("plan with bad value: %d", c)
	}
	// Test now runs the script with the values; the viewer may not.
	body := map[string]any{"server_id": 1, "params": map[string]string{"SERVICES": "sshd"}}
	if c := apiCall(t, mux, viewer, "POST", "/api/v1/validation-scripts/"+sid+"/test", body, nil); c != 403 {
		t.Fatalf("viewer test: %d", c)
	}
	var res struct {
		Ran, Passed bool
		Output      string
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts/"+sid+"/test", body, &res); c != 200 || !res.Ran || !res.Passed || tester.ran.Params["SERVICES"] != "sshd" {
		t.Fatal(c, res, tester.ran)
	}
	// A drain script is never run.
	tester.ran = nil
	var d ValidationScript
	apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts", map[string]any{"name": "d", "script": script, "role": "drain"}, &d)
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts/"+itoa(d.ID)+"/test", body, &res); c != 200 || res.Ran || tester.ran != nil {
		t.Fatal(c, res)
	}
	// Discover.
	var hs HostState
	if c := apiCall(t, mux, admin, "POST", "/api/v1/servers/1/host-state", nil, &hs); c != 200 || hs.TCP[0] != 22 {
		t.Fatal(c, hs)
	}
}
