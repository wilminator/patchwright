package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// --- fakes ---

type fakeJobs struct {
	mu      sync.Mutex
	next    int64
	jobs    map[int64]model.Job
	order   []string                 // "kind:server" in enqueue order
	fail    map[string]bool          // "kind:server" -> job fails
	block   map[string]chan struct{} // "kind:server" -> Wait blocks until closed
	enqueue map[string]int
	// incomplete: "kind:server" -> the job ends incomplete with this result.
	incomplete map[string]string
}

func newFakeJobs() *fakeJobs {
	return &fakeJobs{jobs: map[int64]model.Job{}, fail: map[string]bool{}, block: map[string]chan struct{}{}, enqueue: map[string]int{}}
}

func key(kind model.JobKind, server int64) string { return fmt.Sprintf("%s:%d", kind, server) }

func (f *fakeJobs) Enqueue(_ context.Context, j model.Job) (model.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	j.ID = f.next
	j.Status = model.JobQueued
	f.jobs[j.ID] = j
	k := key(j.Kind, j.ServerID)
	f.order = append(f.order, k)
	f.enqueue[k]++
	return j, nil
}

func (f *fakeJobs) Wait(ctx context.Context, id int64) (model.Job, error) {
	f.mu.Lock()
	j, ok := f.jobs[id]
	ch := f.block[key(j.Kind, j.ServerID)]
	f.mu.Unlock()
	if !ok {
		return model.Job{}, errors.New("no such job")
	}
	if ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return model.Job{}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[key(j.Kind, j.ServerID)] {
		j.Status, j.Error = model.JobFailed, "boom"
	} else if res := f.incomplete[key(j.Kind, j.ServerID)]; res != "" {
		j.Status, j.Error, j.Result = model.JobIncomplete, "1 updates installed, 1 did not install", []byte(res)
	} else {
		j.Status = model.JobSucceeded
	}
	return j, nil
}

func (f *fakeJobs) count(kind model.JobKind, server int64) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enqueue[key(kind, server)]
}

type fakeSnap struct {
	mu       sync.Mutex
	taken    map[int64]int64 // snapshot -> server
	reverted []int64
	fail     map[int64]error // server -> error from Take
}

func (s *fakeSnap) Take(_ context.Context, server int64, _ string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.fail[server]; err != nil {
		return 0, err
	}
	if s.taken == nil {
		s.taken = map[int64]int64{}
	}
	id := 1000 + server
	s.taken[id] = server
	return id, nil
}

func (s *fakeSnap) Revert(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reverted = append(s.reverted, id)
	return nil
}

type fakeValidator struct {
	jobs *fakeJobs
	mu   sync.Mutex
	fail map[int64]bool
	// at records, per server, how many reboot jobs had been enqueued in
	// total when it was validated: proves dependency ordering.
	validated []int64
	hooks     []string       // "script<id>:<server>" in call order
	hookFail  map[int64]bool // server -> hook script fails
	failFirst bool           // the first server validated fails
	down      map[int64]bool // nodes between reboot and validated
	maxDown   int
}

// HealthCheck runs right after a reboot job: count the node as down until
// Validate finishes, so tests can see how many were down at once.
func (v *fakeValidator) HealthCheck(_ context.Context, id int64, _ time.Duration) error {
	v.mu.Lock()
	if v.down == nil {
		v.down = map[int64]bool{}
	}
	v.down[id] = true // health checks repeat after the settle wait
	v.maxDown = max(v.maxDown, len(v.down))
	v.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // give other goroutines a chance to overlap
	return nil
}

func (v *fakeValidator) Validate(_ context.Context, id int64, _ DeploymentPlan) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.down, id)
	v.validated = append(v.validated, id)
	if v.failFirst && len(v.validated) == 1 {
		return "check failed", fmt.Errorf("%w: first node", ErrValidationFailed)
	}
	if v.fail[id] {
		return "check failed", fmt.Errorf("%w: http_200", ErrValidationFailed)
	}
	return "ok", nil
}

func (v *fakeValidator) RunHook(_ context.Context, id int64, ref ValidationRef) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hooks = append(v.hooks, fmt.Sprintf("script%d:%d", ref.ScriptID, id))
	if v.hookFail[id] {
		return "hook failed", errors.New("exit 1")
	}
	return "hook ok\n", nil
}

type fakeInv struct {
	servers map[int64]model.Server
	groups  map[int64]model.Group
	deps    []model.RebootDependency
}

func (f *fakeInv) GetServer(_ context.Context, id int64) (model.Server, error) {
	s, ok := f.servers[id]
	if !ok {
		return model.Server{}, ErrNotFound
	}
	return s, nil
}

func (f *fakeInv) GetGroup(_ context.Context, id int64) (model.Group, error) {
	g, ok := f.groups[id]
	if !ok {
		return model.Group{}, ErrNotFound
	}
	return g, nil
}

func (f *fakeInv) ListGroups(context.Context) ([]model.Group, error) {
	out := make([]model.Group, 0, len(f.groups))
	for _, g := range f.groups {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b model.Group) int { return int(a.ID - b.ID) })
	return out, nil
}

func (f *fakeInv) ListRebootDependencies(context.Context, *int64) ([]model.RebootDependency, error) {
	return f.deps, nil
}

type harness struct {
	repo *MemRepo
	jobs *fakeJobs
	snap *fakeSnap
	val  *fakeValidator
	inv  *fakeInv
	o    *Orchestrator
	// slept records settle waits (cluster tests).
	slept []time.Duration
}

func newHarness(n int) *harness {
	h := &harness{repo: NewMemRepo(), jobs: newFakeJobs(), snap: &fakeSnap{}, inv: &fakeInv{servers: map[int64]model.Server{}, groups: map[int64]model.Group{}}}
	h.val = &fakeValidator{jobs: h.jobs, fail: map[int64]bool{}, hookFail: map[int64]bool{}}
	var ids []int64
	for i := int64(1); i <= int64(n); i++ {
		h.inv.servers[i] = model.Server{ID: i, RebootRequired: true}
		ids = append(ids, i)
	}
	h.inv.groups[1] = model.Group{ID: 1, ServerIDs: ids}
	h.o = h.newOrch()
	return h
}

func (h *harness) newOrch() *Orchestrator {
	return &Orchestrator{Repo: h.repo, Jobs: h.jobs, Snapshots: h.snap, Validator: h.val, Inventory: h.inv, Locker: NewMemLocker()}
}

func (h *harness) plan(t *testing.T, p DeploymentPlan) DeploymentPlan {
	t.Helper()
	if p.Name == "" {
		p.Name = "p"
	}
	if p.TargetGroupIDs == nil && p.TargetServerIDs == nil {
		p.TargetGroupIDs = []int64{1}
	}
	if p.Reboot == "" {
		p.Reboot = RebootAlways
	}
	p, err := h.repo.CreatePlan(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (h *harness) startAndRun(t *testing.T, p DeploymentPlan) Deployment {
	t.Helper()
	ctx := context.Background()
	d, err := h.o.Start(ctx, p.ID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.o.Execute(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	d, err = h.repo.GetDeployment(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func stages(d Deployment) map[int64]Stage {
	m := map[int64]Stage{}
	for _, s := range d.Servers {
		m[s.ServerID] = s.Stage
	}
	return m
}

// --- tests ---

func TestOrchestratorSuccess(t *testing.T) {
	h := newHarness(3)
	p := h.plan(t, DeploymentPlan{Snapshot: true, RevertOnFailure: true})
	d := h.startAndRun(t, p)
	if d.Status != DeploySucceeded {
		t.Fatalf("status %s: %s", d.Status, d.Error)
	}
	for _, s := range d.Servers {
		if s.Stage != StageDone || s.SnapshotID == nil || s.InstallJobID == nil || s.RebootJobID == nil || !s.Rebooted {
			t.Errorf("server %+v", s)
		}
	}
	// Every install happens before any reboot (update/reboot decoupling).
	seenReboot := false
	for _, k := range h.jobs.order {
		if k[:6] == "reboot" {
			seenReboot = true
		} else if seenReboot {
			t.Fatalf("job %s after a reboot: %v", k, h.jobs.order)
		}
	}
}

// Server 1's install is incomplete: it is still rebooted and validated, and
// the run ends incomplete. Server 2's package manager broke off: no reboot.
func TestOrchestratorIncompleteInstall(t *testing.T) {
	h := newHarness(2)
	h.jobs.incomplete = map[string]string{key(model.JobInstall, 1): `{"install":{}}`}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeployIncomplete || d.Error != "on 1 of 2 servers some updates did not install" {
		t.Fatalf("%s %q", d.Status, d.Error)
	}
	if s := d.Servers[0]; s.Stage != StageDone || !s.Rebooted || s.Error == "" {
		t.Fatalf("server 1: %+v", s)
	}

	h = newHarness(2)
	h.jobs.incomplete = map[string]string{key(model.JobInstall, 2): `{"install":{},"error":"dpkg broke"}`}
	d = h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeployFailed || stages(d)[2] != StageFailed || h.jobs.count(model.JobReboot, 2) != 0 {
		t.Fatalf("%s %v", d.Status, stages(d))
	}
}

func TestOrchestratorRebootIfRequired(t *testing.T) {
	h := newHarness(2)
	h.inv.servers[2] = model.Server{ID: 2, RebootRequired: false}
	p := h.plan(t, DeploymentPlan{Reboot: RebootIfRequired})
	d := h.startAndRun(t, p)
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	if h.jobs.count(model.JobReboot, 1) != 1 || h.jobs.count(model.JobReboot, 2) != 0 {
		t.Fatalf("reboots: %v", h.jobs.order)
	}
	if h.jobs.count(model.JobScan, 1) != 1 {
		t.Fatal("expected post-install scan")
	}
}

func TestOrchestratorValidationFailureReverts(t *testing.T) {
	h := newHarness(2)
	h.val.fail[2] = true
	p := h.plan(t, DeploymentPlan{Snapshot: true, RevertOnFailure: true})
	d := h.startAndRun(t, p)
	if d.Status != DeployFailed {
		t.Fatal(d.Status)
	}
	st := stages(d)
	if st[1] != StageDone || st[2] != StageFailed {
		t.Fatalf("stages %v", st)
	}
	if len(h.snap.reverted) != 1 || h.snap.reverted[0] != 1002 {
		t.Fatalf("reverted %v", h.snap.reverted)
	}
	for _, s := range d.Servers {
		if s.ServerID == 2 && (!s.Reverted || s.Output != "check failed") {
			t.Fatalf("server 2: %+v", s)
		}
	}
}

func TestOrchestratorNoRevertWithoutFlag(t *testing.T) {
	h := newHarness(1)
	h.val.fail[1] = true
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Snapshot: true}))
	if d.Status != DeployFailed || len(h.snap.reverted) != 0 {
		t.Fatal(d.Status, h.snap.reverted)
	}
}

func TestOrchestratorMaxFailuresHalts(t *testing.T) {
	h := newHarness(5)
	h.jobs.fail[key(model.JobInstall, 1)] = true
	h.jobs.fail[key(model.JobInstall, 2)] = true
	// MaxParallel 1 makes the order deterministic: 1 fails, 2 fails,
	// limit reached, 3..5 never start.
	p := h.plan(t, DeploymentPlan{MaxParallel: 1, MaxFailures: 2})
	d := h.startAndRun(t, p)
	if d.Status != DeployFailed {
		t.Fatal(d.Status)
	}
	st := stages(d)
	want := map[int64]Stage{1: StageFailed, 2: StageFailed, 3: StageSkipped, 4: StageSkipped, 5: StageSkipped}
	for id, s := range want {
		if st[id] != s {
			t.Errorf("server %d: %s want %s", id, st[id], s)
		}
	}
	if h.jobs.count(model.JobInstall, 3) != 0 {
		t.Fatal("server 3 should never have been installed")
	}
}

func TestOrchestratorDependencyOrdering(t *testing.T) {
	h := newHarness(4)
	// 1 -> 2 -> 3; 4 independent.
	h.inv.deps = []model.RebootDependency{edge(1, 2), edge(2, 3)}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	pos := map[int64]int{}
	for i, id := range h.val.validated {
		pos[id] = i
	}
	if !(pos[1] < pos[2] && pos[2] < pos[3]) {
		t.Fatalf("validation order %v", h.val.validated)
	}
	if d.Waves[0][0] != 1 || len(d.Waves[0]) != 2 {
		t.Fatalf("waves %v", d.Waves)
	}
}

func TestOrchestratorFailedDependencySkipsDependents(t *testing.T) {
	h := newHarness(3)
	h.inv.deps = []model.RebootDependency{edge(1, 2)}
	h.val.fail[1] = true
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{}))
	st := stages(d)
	if st[1] != StageFailed || st[2] != StageSkipped || st[3] != StageDone {
		t.Fatalf("stages %v", st)
	}
	if h.jobs.count(model.JobReboot, 2) != 0 {
		t.Fatal("dependent must not reboot")
	}
}

func TestOrchestratorRejectsCycle(t *testing.T) {
	h := newHarness(2)
	h.inv.deps = []model.RebootDependency{edge(1, 2), edge(2, 1)}
	_, err := h.o.Start(context.Background(), h.plan(t, DeploymentPlan{}).ID, "alice", nil)
	if !errors.Is(err, ErrCycle) {
		t.Fatal(err)
	}
}

func TestOrchestratorResume(t *testing.T) {
	h := newHarness(2)
	gate := make(chan struct{})
	h.jobs.block[key(model.JobInstall, 2)] = gate
	p := h.plan(t, DeploymentPlan{Snapshot: true})
	d, err := h.o.Start(context.Background(), p.ID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}

	// First process: runs until server 2's install is waiting, then "crashes".
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.o.Execute(ctx, d.ID) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		cur, _ := h.repo.GetDeployment(context.Background(), d.ID)
		st := stages(cur)
		if st[1] == StageWaitingWindow && h.jobs.count(model.JobInstall, 2) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never reached mid-run state: %v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, errAborted) {
		t.Fatalf("want errAborted, got %v", err)
	}
	cur, _ := h.repo.GetDeployment(context.Background(), d.ID)
	if cur.Status != DeployRunning || stages(cur)[2] != StageInstall {
		t.Fatalf("after crash: %s %v", cur.Status, stages(cur))
	}

	// Second process picks it up via Run's claim loop.
	close(gate)
	o2 := h.newOrch()
	o2.PollInterval = 10 * time.Millisecond
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go o2.Run(ctx2)
	for {
		cur, _ = h.repo.GetDeployment(context.Background(), d.ID)
		if cur.Status.Terminal() {
			break
		}
		if time.Now().After(deadline.Add(2 * time.Second)) {
			t.Fatalf("not finished: %s %v", cur.Status, stages(cur))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cur.Status != DeploySucceeded {
		t.Fatal(cur.Status, cur.Error)
	}
	// The crux: no duplicate install, no second snapshot of server 1.
	for id := int64(1); id <= 2; id++ {
		if n := h.jobs.count(model.JobInstall, id); n != 1 {
			t.Errorf("server %d installed %d times", id, n)
		}
	}
	if len(h.snap.taken) != 2 {
		t.Errorf("snapshots %v", h.snap.taken)
	}
}

func TestOrchestratorRebootWindowAndCancel(t *testing.T) {
	h := newHarness(1)
	// Window opens at 22:00; "now" is 12:00, so the reboot must wait.
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	h.o.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	var slept time.Duration
	h.o.PollInterval = time.Hour
	h.o.Sleep = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
		slept += d
		return nil
	}
	p := h.plan(t, DeploymentPlan{RebootWindow: &TimeWindow{Start: "22:00", End: "23:00"}})
	d := h.startAndRun(t, p)
	if d.Status != DeploySucceeded || slept != 10*time.Hour {
		t.Fatalf("status %s slept %s", d.Status, slept)
	}

	// Cancel while waiting for the window: the server is skipped.
	h2 := newHarness(1)
	h2.o.Now = func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }
	var dep Deployment
	h2.o.Sleep = func(context.Context, time.Duration) error {
		return h2.o.Cancel(context.Background(), dep.ID)
	}
	p2 := h2.plan(t, DeploymentPlan{RebootWindow: &TimeWindow{Start: "22:00", End: "23:00"}})
	dep, _ = h2.o.Start(context.Background(), p2.ID, "bob", nil)
	if err := h2.o.Execute(context.Background(), dep.ID); err != nil {
		t.Fatal(err)
	}
	dep, _ = h2.repo.GetDeployment(context.Background(), dep.ID)
	if dep.Status != DeployCancelled || stages(dep)[1] != StageSkipped || h2.jobs.count(model.JobReboot, 1) != 0 {
		t.Fatalf("cancel: %s %v", dep.Status, stages(dep))
	}
}

func TestStartPinsLatestScriptVersion(t *testing.T) {
	h := newHarness(1)
	ctx := context.Background()
	s, _ := h.repo.CreateScript(ctx, ValidationScript{Name: "x", Shell: ShellPOSIX, Script: "true"})
	_, _ = h.repo.AddScriptVersion(ctx, ValidationScript{ID: s.ID, Name: "x", Shell: ShellPOSIX, Script: "true # v2"})
	p := h.plan(t, DeploymentPlan{Validations: []ValidationRef{{ScriptID: s.ID}}})
	d, err := h.o.Start(ctx, p.ID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Plan.Validations[0].Version != 2 {
		t.Fatalf("pinned %d", d.Plan.Validations[0].Version)
	}
}
