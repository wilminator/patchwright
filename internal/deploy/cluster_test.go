package deploy

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// cluster makes group 2 an HA cluster of the given servers. Settle sleeps
// are recorded instead of slept.
func (h *harness) cluster(redundancy string, drain, resume *int64, members ...int64) {
	h.inv.groups[2] = model.Group{ID: 2, Name: "sql-ag", ServerIDs: members, HACluster: true,
		Redundancy: redundancy, SettleSeconds: 300, DrainScriptID: drain, ResumeScriptID: resume}
	h.o.Sleep = func(_ context.Context, d time.Duration) error {
		h.val.mu.Lock()
		h.slept = append(h.slept, d)
		h.val.mu.Unlock()
		return nil
	}
}

func (h *harness) script(t *testing.T, name string) *int64 {
	t.Helper()
	s, err := h.repo.CreateScript(context.Background(), ValidationScript{Name: name, Shell: ShellPOSIX, Script: "true"})
	if err != nil {
		t.Fatal(err)
	}
	return &s.ID
}

func TestClusterRollsOneAtATime(t *testing.T) {
	h := newHarness(4)
	h.cluster("N+1", nil, nil, 1, 2, 3) // server 4 is not in the cluster
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	if len(d.Waves) != 1 {
		t.Fatalf("no dependencies, so one wave expected: %v", d.Waves)
	}
	// 4 can overlap with one cluster node, but never two cluster nodes.
	if h.val.maxDown > 2 {
		t.Fatalf("%d nodes down at once", h.val.maxDown)
	}
	if len(d.Clusters) != 1 || !slices.Equal(d.Clusters[0].Members, []int64{1, 2, 3}) || d.Clusters[0].MaxDown != 1 {
		t.Fatalf("clusters %+v", d.Clusters)
	}
	// Each cluster node waited 5 minutes before counting as online; server 4
	// (no cluster) did not.
	if len(h.slept) != 3 || h.slept[0] != 5*time.Minute {
		t.Fatalf("settle sleeps %v", h.slept)
	}
}

func TestClusterPercentRedundancy(t *testing.T) {
	h := newHarness(6)
	h.cluster("50%", nil, nil, 1, 2, 3, 4, 5, 6) // 3 must stay up: 3 may go down
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	if d.Clusters[0].MaxDown != 3 || h.val.maxDown > 3 {
		t.Fatalf("max down %d (policy %d), want <= 3", h.val.maxDown, d.Clusters[0].MaxDown)
	}
}

func TestClusterAlreadyDownMemberUsesBudget(t *testing.T) {
	h := newHarness(3)
	h.cluster("N+1", nil, nil, 1, 2, 3)
	h.inv.servers[3] = model.Server{ID: 3, RebootRequired: true, LastScanStatus: "error"}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{TargetServerIDs: []int64{1, 2}}))
	for _, s := range d.Servers {
		if s.Stage != StageSkipped || h.jobs.count(model.JobReboot, s.ServerID) != 0 {
			t.Fatalf("server %d: %s %q", s.ServerID, s.Stage, s.Error)
		}
	}
	if d.Clusters[0].AlreadyDown != 1 || d.Clusters[0].MaxDown != 0 {
		t.Fatalf("policy %+v", d.Clusters[0])
	}
}

func TestClusterStopsAfterFailedNode(t *testing.T) {
	h := newHarness(3)
	h.cluster("N+1", nil, nil, 1, 2, 3)
	h.val.failFirst = true
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeployFailed {
		t.Fatal(d.Status)
	}
	var failed, skipped int
	for _, s := range d.Servers {
		switch s.Stage {
		case StageFailed:
			failed++
		case StageSkipped:
			skipped++
			if h.jobs.count(model.JobReboot, s.ServerID) != 0 {
				t.Fatalf("skipped server %d was rebooted", s.ServerID)
			}
		}
	}
	if failed != 1 || skipped != 2 {
		t.Fatalf("failed %d skipped %d: %v", failed, skipped, stages(d))
	}
}

func TestClusterDrainValidateResumeOrder(t *testing.T) {
	h := newHarness(2)
	drain, check, resume := h.script(t, "drain"), h.script(t, "check"), h.script(t, "resume")
	h.cluster("N+1", drain, resume, 1, 2)
	g := h.inv.groups[2]
	g.ValidationScriptID = check
	h.inv.groups[2] = g
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	// One node at a time: drain -> (reboot, settle, plan validation) ->
	// cluster validation -> resume, then the next node.
	want := []string{"script1:", "script2:", "script3:", "script1:", "script2:", "script3:"}
	if len(h.val.hooks) != 6 {
		t.Fatalf("hooks %v", h.val.hooks)
	}
	for i, w := range want {
		if h.val.hooks[i][:len(w)] != w {
			t.Fatalf("hook %d = %s, want %s*: %v", i, h.val.hooks[i], w, h.val.hooks)
		}
	}
	if h.val.hooks[0][8:] != h.val.hooks[2][8:] || h.val.hooks[3][8:] != h.val.hooks[5][8:] {
		t.Fatalf("a node's three scripts must run together: %v", h.val.hooks)
	}
}

func TestClusterValidationFailureFailsNode(t *testing.T) {
	h := newHarness(2)
	check := h.script(t, "check")
	resume := h.script(t, "resume")
	h.cluster("N+1", nil, resume, 1, 2)
	g := h.inv.groups[2]
	g.ValidationScriptID = check
	h.inv.groups[2] = g
	h.val.hookFail[1], h.val.hookFail[2] = true, true
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeployFailed {
		t.Fatal(d.Status)
	}
	for _, hk := range h.val.hooks {
		if hk[:7] == "script2" { // resume must not run after a failed validation
			t.Fatalf("resume ran: %v", h.val.hooks)
		}
	}
}

func TestClusterDrainFailureDoesNotReboot(t *testing.T) {
	h := newHarness(2)
	drain := h.script(t, "drain")
	h.cluster("N+1", drain, nil, 1, 2)
	h.val.hookFail[1], h.val.hookFail[2] = true, true
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeployFailed {
		t.Fatal(d.Status)
	}
	if h.jobs.count(model.JobReboot, 1)+h.jobs.count(model.JobReboot, 2) != 0 {
		t.Fatalf("rebooted after a failed drain: %v", h.jobs.order)
	}
	st := stages(d)
	if !((st[1] == StageFailed && st[2] == StageSkipped) || (st[2] == StageFailed && st[1] == StageSkipped)) {
		t.Fatalf("stages %v", st)
	}
}

func TestClusterNoRebootNeededSkipsHooks(t *testing.T) {
	h := newHarness(2)
	drain := h.script(t, "drain")
	h.cluster("N+1", drain, nil, 1, 2)
	h.inv.servers[1] = model.Server{ID: 1}
	h.inv.servers[2] = model.Server{ID: 2}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Reboot: RebootIfRequired}))
	if d.Status != DeploySucceeded || len(h.val.hooks) != 0 {
		t.Fatalf("%s hooks %v", d.Status, h.val.hooks)
	}
}

func TestGroupDependencyEnds(t *testing.T) {
	h := newHarness(5)
	h.inv.groups[2] = model.Group{ID: 2, ServerIDs: []int64{1, 2}} // databases
	h.inv.groups[3] = model.Group{ID: 3, ServerIDs: []int64{3, 4}} // apps
	h.inv.deps = []model.RebootDependency{
		{BeforeGroupID: 2, AfterGroupID: 3},  // group -> group
		{BeforeGroupID: 3, AfterServerID: 5}, // group -> server
	}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	want := [][]int64{{1, 2}, {3, 4}, {5}}
	if !slices.EqualFunc(d.Waves, want, slices.Equal) {
		t.Fatalf("waves %v want %v", d.Waves, want)
	}
	if !slices.Equal(d.Prereqs[5], []int64{3, 4}) || !slices.Equal(d.Prereqs[3], []int64{1, 2}) {
		t.Fatalf("prereqs %v", d.Prereqs)
	}
}

func TestGroupDependencyOverlapIsCycle(t *testing.T) {
	h := newHarness(3)
	h.inv.groups[2] = model.Group{ID: 2, ServerIDs: []int64{1, 2}}
	h.inv.groups[3] = model.Group{ID: 3, ServerIDs: []int64{2, 3}} // 2 is in both
	h.inv.deps = []model.RebootDependency{{BeforeGroupID: 2, AfterGroupID: 3}}
	_, err := h.o.Start(context.Background(), h.plan(t, DeploymentPlan{}).ID, "alice", nil)
	if !errors.Is(err, ErrCycle) {
		t.Fatalf("err = %v, want a cycle", err)
	}
}
