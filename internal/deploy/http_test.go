package deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot/undo"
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
	// The second confirmation step: preflight lists blocked servers, and an
	// acknowledgment for a server outside the plan is refused.
	h.o.Safety = fakeSafety{level: map[int64]string{2: ProtectionNone}, undo: map[int64]undo.Report{2: gone}}
	var pre struct{ Items []ServerPreflight }
	var snapPlan DeploymentPlan
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans", map[string]any{"name": "snap", "target_server_ids": []int64{1, 2}, "snapshot": true}, &snapPlan); c != 201 {
		t.Fatal(c)
	}
	if c := apiCall(t, mux, scopedOp, "POST", "/api/v1/deployment-plans/"+itoa(snapPlan.ID)+"/preflight", nil, nil); c != 403 {
		t.Fatalf("scoped preflight: %d", c)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployment-plans/"+itoa(snapPlan.ID)+"/preflight", nil, &pre); c != 200 ||
		len(pre.Items) != 2 || pre.Items[0].Blocked || !pre.Items[1].Blocked || pre.Items[1].Undo == nil || pre.Items[1].Undo.NotUndoable != 93 {
		t.Fatal(c, pre)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments", map[string]any{"plan_id": snapPlan.ID, "acknowledge_unprotected_server_ids": []int64{99}}, nil); c != 400 {
		t.Fatalf("ack of a non-target: %d", c)
	}
	h.o.Safety = nil
	var d Deployment
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments", map[string]any{"plan_id": p.ID, "acknowledge_unprotected_server_ids": []int64{2}}, &d); c != 202 || !d.Acknowledged(2) || d.Status != DeployPending {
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
