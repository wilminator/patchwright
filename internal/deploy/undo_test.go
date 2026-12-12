package deploy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// undoSnap is a fakeSnap that can also say whether updates can be undone.
type undoSnap struct {
	*fakeSnap
	undo map[int64]error
}

func (s undoSnap) CheckUndo(_ context.Context, server int64, _ model.InstallParams) error {
	return s.undo[server]
}

func TestUndoCheck(t *testing.T) {
	setup := func() *harness {
		h := newHarness(4)
		h.o.Snapshots = undoSnap{h.snap, map[int64]error{
			1: &CannotUndoError{Packages: []string{"curl"}, Total: 3},
			2: fmt.Errorf("%w: no method", ErrSnapshotUnavailable),
			3: errors.New("unreachable"),
		}}
		return h
	}
	no := false

	// The question asked before the start.
	h := setup()
	p := h.plan(t, DeploymentPlan{Snapshot: true, TargetServerIDs: []int64{1, 2, 3, 4}})
	mux := http.NewServeMux()
	(&Handler{Repo: h.repo, Orch: h.o, Inventory: h.inv}).Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewer := auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}
	path := "/api/v1/deployment-plans/" + itoa(p.ID) + "/undo-check"
	var res struct {
		Problems  []UndoProblem
		Unchecked []int64
	}
	if c := apiCall(t, mux, viewer, "POST", path, nil, nil); c != 403 {
		t.Fatalf("viewer: %d", c)
	}
	if c := apiCall(t, mux, admin, "POST", path, nil, &res); c != 200 || len(res.Problems) != 2 || len(res.Unchecked) != 1 || res.Unchecked[0] != 3 {
		t.Fatalf("%d %+v", c, res)
	}
	if pr := res.Problems[0]; pr.ServerID != 1 || len(pr.Packages) != 1 || !strings.Contains(pr.Reason, "1 of 3 updates cannot be undone") {
		t.Fatalf("%+v", pr)
	}
	for _, q := range []DeploymentPlan{{Snapshot: true, SnapshotRequired: &no}, {Snapshot: false}} {
		if pr, _ := h.o.UndoProblems(context.Background(), q, []int64{1, 2}); len(pr) != 0 {
			t.Fatalf("plan that does not require a snapshot asks: %+v", pr)
		}
	}

	// Not accepted (a schedule, for example): nothing is installed there.
	d := h.startAndRun(t, p)
	if s := stages(d); s[1] != StageFailed || s[2] != StageFailed || s[3] != StageFailed || s[4] != StageDone {
		t.Fatalf("%v", s)
	}
	if h.jobs.count(model.JobInstall, 1) != 0 || h.jobs.count(model.JobInstall, 4) != 1 {
		t.Fatalf("%v", h.jobs.order)
	}

	// Accepted for server 1 only, through the API.
	h = setup()
	p = h.plan(t, DeploymentPlan{Snapshot: true, TargetServerIDs: []int64{1, 2, 4}, AcceptNoSnapshot: []int64{2}})
	mux = http.NewServeMux()
	(&Handler{Repo: h.repo, Orch: h.o, Inventory: h.inv}).Routes(mux)
	if c := apiCall(t, mux, admin, "POST", "/api/v1/deployments", map[string]any{"plan_id": p.ID, "accept_no_snapshot": []int64{1}}, &d); c != 202 {
		t.Fatal(c)
	}
	if err := h.o.Execute(context.Background(), d.ID); err != nil {
		t.Fatal(err)
	}
	d, _ = h.repo.GetDeployment(context.Background(), d.ID)
	if s := stages(d); s[1] != StageDone || s[2] != StageFailed || s[4] != StageDone {
		t.Fatalf("%v", s)
	}
	for _, s := range d.Servers {
		if s.ServerID == 1 && (s.SnapshotID != nil || !strings.Contains(s.SnapshotNote, "accepted by root")) {
			t.Fatalf("%+v", s)
		}
	}
}
