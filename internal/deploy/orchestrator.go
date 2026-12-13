package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// ErrNoTargets is returned by Start when a plan resolves to zero servers.
var ErrNoTargets = errors.New("plan has no target servers")

// errAborted means "this process is shutting down": the orchestrator stops
// without recording a failure, so a restarted replica resumes the run.
var errAborted = errors.New("orchestrator stopped")

// Orchestrator turns deployment records into actions. Many replicas may run
// one; a per-deployment Locker key ensures exactly one of them drives each
// deployment at a time.
//
// Why poll the database instead of handing work over in memory? Because the
// database is the only thing every replica shares and the only thing that
// survives a crash. POST /deployments and the scheduler both just insert a
// pending row and call Kick; whichever replica claims the lock runs it.
type Orchestrator struct {
	Repo      Repo
	Jobs      JobRunner
	Snapshots Snapshotter // may be nil if no plan uses snapshots
	Validator ValidationRunner
	Baselines BaselineResolver // optional: version baselines and holds
	// Publisher, when set, hears about every successful deployment.
	Publisher DeploymentPublisher
	Inventory Inventory
	Locker    Locker
	Log       *slog.Logger

	// Now and Sleep are swappable so tests can fast-forward through
	// reboot windows. Sleep returns ctx.Err() if ctx ends first.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	// PollInterval is how often Run looks for unclaimed deployments and how
	// often a window wait re-checks for cancellation (default 15s).
	PollInterval time.Duration

	kickOnce sync.Once
	kick     chan struct{}
	mu       sync.Mutex
	active   map[int64]bool
}

func (o *Orchestrator) init() {
	o.kickOnce.Do(func() {
		o.kick = make(chan struct{}, 1)
		o.active = map[int64]bool{}
		if o.Now == nil {
			o.Now = time.Now
		}
		if o.Sleep == nil {
			o.Sleep = sleepCtx
		}
		if o.PollInterval <= 0 {
			o.PollInterval = 15 * time.Second
		}
		if o.Log == nil {
			o.Log = slog.Default()
		}
	})
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Kick asks Run to look for work now instead of at the next poll.
func (o *Orchestrator) Kick() {
	o.init()
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// openNow keeps the servers for which w, read in their own time zone, is open.
func (o *Orchestrator) openNow(ctx context.Context, ids []int64, w TimeWindow) ([]int64, error) {
	now := o.Now()
	var out []int64
	for _, id := range ids {
		srv, err := o.Inventory.GetServer(ctx, id)
		if err != nil {
			return nil, err
		}
		if w.ForServer(srv.Timezone).Contains(now) {
			out = append(out, id)
		}
	}
	return out, nil
}

// Start creates a pending deployment of plan planID. It freezes a copy of
// the plan (with "latest" validation scripts resolved to concrete
// versions), resolves groups to servers, and computes reboot waves now, so
// a cycle is reported to the caller immediately rather than mid-run.
func (o *Orchestrator) Start(ctx context.Context, planID int64, startedBy string, scheduleID *int64) (Deployment, error) {
	return o.StartAccepting(ctx, planID, startedBy, scheduleID, nil)
}

// StartAccepting is Start for a user who accepted that the servers in
// noSnapshot are patched even if the updates cannot be undone there.
func (o *Orchestrator) StartAccepting(ctx context.Context, planID int64, startedBy string, scheduleID *int64, noSnapshot []int64) (Deployment, error) {
	o.init()
	plan, err := o.Repo.GetPlan(ctx, planID)
	if err != nil {
		return Deployment{}, err
	}
	if scheduleID != nil {
		// A schedule's own targets replace the plan's.
		if sc, err := o.Repo.GetSchedule(ctx, *scheduleID); err == nil &&
			len(sc.TargetGroupIDs)+len(sc.TargetServerIDs) > 0 {
			plan.TargetGroupIDs, plan.TargetServerIDs = sc.TargetGroupIDs, sc.TargetServerIDs
		}
	}
	plan.AcceptNoSnapshot = noSnapshot
	targets, err := o.ResolveTargets(ctx, plan)
	if err != nil {
		return Deployment{}, err
	}
	if scheduleID != nil {
		if sc, err := o.Repo.GetSchedule(ctx, *scheduleID); err == nil && sc.MaintenanceWindow != nil && sc.MaintenanceWindow.PerServer() {
			// Only servers whose own local window is open right now.
			if targets, err = o.openNow(ctx, targets, *sc.MaintenanceWindow); err != nil {
				return Deployment{}, err
			}
		}
	}
	if len(targets) == 0 {
		return Deployment{}, ErrNoTargets
	}
	deps, groups, err := rebootGraph(ctx, o.Inventory)
	if err != nil {
		return Deployment{}, fmt.Errorf("list reboot dependencies: %w", err)
	}
	waves, err := PlanWaves(targets, deps, plan.MaxParallel)
	if err != nil {
		return Deployment{}, err
	}
	clusters, err := o.clusterPolicies(ctx, groups, targets)
	if err != nil {
		return Deployment{}, err
	}
	// Pin "latest" to a concrete version, on a copy so the saved plan's
	// slices are not changed.
	for _, refs := range []*[]ValidationRef{&plan.Captures, &plan.Validations} {
		pinned := append([]ValidationRef(nil), *refs...)
		for i, ref := range pinned {
			s, err := o.Repo.GetScript(ctx, ref.ScriptID, ref.Version)
			if err != nil {
				return Deployment{}, fmt.Errorf("validation script %d version %d: %w", ref.ScriptID, ref.Version, err)
			}
			pinned[i].Version = s.Version
		}
		*refs = pinned
	}

	if plan.ApplyBaselines && o.Baselines != nil {
		pins, err := o.Baselines.PinRevisions(ctx, targets)
		if err != nil {
			return Deployment{}, fmt.Errorf("resolve baselines: %w", err)
		}
		plan.BaselinePins = pins
	}

	d := Deployment{
		PlanID:     &plan.ID,
		Plan:       plan,
		Status:     DeployPending,
		StartedBy:  startedBy,
		ScheduleID: scheduleID,
		Waves:      waves,
		Prereqs:    prerequisites(targets, deps),
		Clusters:   clusters,
	}
	for wi, wave := range waves {
		for _, id := range wave {
			d.Servers = append(d.Servers, ServerRun{ServerID: id, Stage: StagePending, Wave: wi})
		}
	}
	d, err = o.Repo.CreateDeployment(ctx, d)
	if err != nil {
		return Deployment{}, err
	}
	o.Kick()
	return d, nil
}

// ResolveTargets returns the plan's servers: explicit ids plus members of
// the target groups, de-duplicated and sorted.
func (o *Orchestrator) ResolveTargets(ctx context.Context, p DeploymentPlan) ([]int64, error) {
	seen := map[int64]bool{}
	var ids []int64
	add := func(id int64) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range p.TargetServerIDs {
		add(id)
	}
	for _, gid := range p.TargetGroupIDs {
		g, err := o.Inventory.GetGroup(ctx, gid)
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", gid, err)
		}
		for _, id := range g.ServerIDs {
			add(id)
		}
	}
	sortIDs(ids)
	return ids, nil
}

// Cancel requests cancellation. In-flight jobs are allowed to finish (an
// interrupted package install is worse than a finished one); servers not
// yet started are marked skipped.
func (o *Orchestrator) Cancel(ctx context.Context, id int64) error {
	o.init()
	err := o.Repo.SetDeploymentStatus(ctx, id, DeployCancelling, "cancel requested", DeployPending, DeployRunning)
	if err == nil {
		o.Kick()
	}
	return err
}

// Run claims and drives deployments until ctx ends, then waits for the
// deployments it is driving to stop. Call it once per process.
func (o *Orchestrator) Run(ctx context.Context) {
	o.init()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		o.claim(ctx, &wg)
		select {
		case <-ctx.Done():
			return
		case <-o.kick:
		case <-time.After(o.PollInterval):
		}
	}
}

func (o *Orchestrator) claim(ctx context.Context, wg *sync.WaitGroup) {
	ds, err := o.Repo.ListActiveDeployments(ctx)
	if err != nil {
		if ctx.Err() == nil {
			o.Log.Error("deploy: list active deployments", "err", err)
		}
		return
	}
	for _, d := range ds {
		o.mu.Lock()
		busy := o.active[d.ID]
		o.mu.Unlock()
		if busy {
			continue
		}
		unlock, ok, err := o.Locker.TryLock(ctx, deploymentLockKey(d.ID))
		if err != nil || !ok {
			continue // another replica owns it (or the DB hiccuped; retry next poll)
		}
		o.mu.Lock()
		o.active[d.ID] = true
		o.mu.Unlock()
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			defer func() {
				o.mu.Lock()
				delete(o.active, id)
				o.mu.Unlock()
				unlock()
			}()
			if err := o.Execute(ctx, id); err != nil && !errors.Is(err, errAborted) && ctx.Err() == nil {
				o.Log.Error("deploy: execute", "deployment", id, "err", err)
			}
		}(d.ID)
	}
}

// run is the in-memory state of one deployment being executed.
type run struct {
	o        *Orchestrator
	d        Deployment
	mu       sync.Mutex
	servers  map[int64]*ServerRun
	failures int
	clusters clusterState
}

// Execute drives deployment id to a terminal state. The caller must hold
// its lock. It is safe to call on a deployment that a crashed process left
// half-done: every stage looks at what was already recorded first.
func (o *Orchestrator) Execute(ctx context.Context, id int64) error {
	o.init()
	d, err := o.Repo.GetDeployment(ctx, id)
	if err != nil {
		return err
	}
	if d.Status.Terminal() {
		return nil
	}
	if d.Status == DeployPending {
		if err := o.Repo.SetDeploymentStatus(ctx, id, DeployRunning, "", DeployPending); err != nil {
			// Cancelled between load and now: fall through to the finish path.
			if !errors.Is(err, ErrConflict) {
				return err
			}
		}
	}
	r := &run{o: o, d: d, servers: map[int64]*ServerRun{}, clusters: newClusterState(d.Clusters)}
	for i := range d.Servers {
		sr := d.Servers[i]
		r.servers[sr.ServerID] = &sr
		if sr.Stage == StageFailed {
			r.failures++
		}
	}

	if err := r.installPhase(ctx); err != nil {
		return err
	}
	if err := r.rebootPhase(ctx); err != nil {
		return err
	}
	return r.finish(ctx)
}

// --- helpers shared by both phases ---

func (r *run) save(ctx context.Context, sr *ServerRun) error {
	r.mu.Lock()
	cp := *sr
	r.mu.Unlock()
	// Persist even if ctx was just cancelled: a transition that already
	// happened (e.g. "job 17 enqueued") must not be forgotten.
	return r.o.Repo.SaveServerRun(context.WithoutCancel(ctx), r.d.ID, cp)
}

func (r *run) setStage(ctx context.Context, sr *ServerRun, st Stage) error {
	r.mu.Lock()
	sr.Stage = st
	r.mu.Unlock()
	return r.save(ctx, sr)
}

// fail records a server failure. If ctx is done the error is most likely
// our own shutdown, so we leave the stage as is for the next replica.
func (r *run) fail(ctx context.Context, sr *ServerRun, err error) error {
	if ctx.Err() != nil {
		return errAborted
	}
	r.mu.Lock()
	sr.Stage, sr.Error = StageFailed, err.Error()
	r.failures++
	r.mu.Unlock()
	r.o.Log.Warn("deploy: server failed", "deployment", r.d.ID, "server", sr.ServerID, "err", err)
	return r.save(ctx, sr)
}

func (r *run) skip(ctx context.Context, sr *ServerRun, reason string) error {
	r.mu.Lock()
	sr.Stage, sr.Error = StageSkipped, reason
	r.mu.Unlock()
	return r.save(ctx, sr)
}

// halted reports whether MaxFailures has been reached.
func (r *run) halted() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.d.Plan.MaxFailures > 0 && r.failures >= r.d.Plan.MaxFailures
}

// cancelled re-reads the status so a cancel issued on any replica is seen.
func (r *run) cancelled(ctx context.Context) bool {
	d, err := r.o.Repo.GetDeployment(ctx, r.d.ID)
	return err == nil && d.Status == DeployCancelling
}

// gate decides whether a server that has not started yet may start.
// It returns a skip reason, or "" to go ahead.
func (r *run) gate(ctx context.Context) string {
	switch {
	case r.cancelled(ctx):
		return "deployment cancelled"
	case r.halted():
		return fmt.Sprintf("rollout halted: %d failures reached max_failures", r.d.Plan.MaxFailures)
	}
	return ""
}

// job enqueues a job unless one is already recorded in *slot, then waits
// for it. Recording the id before waiting is the crux of safe resume.
func (r *run) job(ctx context.Context, sr *ServerRun, slot **int64, kind model.JobKind, params any) error {
	if *slot == nil {
		raw, err := json.Marshal(params)
		if err != nil {
			return err
		}
		j, err := r.o.Jobs.Enqueue(ctx, model.Job{
			Kind:        kind,
			ServerID:    sr.ServerID,
			Params:      raw,
			RequestedBy: fmt.Sprintf("deployment:%d (%s)", r.d.ID, r.d.StartedBy),
		})
		if err != nil {
			return fmt.Errorf("enqueue %s: %w", kind, err)
		}
		r.mu.Lock()
		id := j.ID
		*slot = &id
		r.mu.Unlock()
		if err := r.save(ctx, sr); err != nil {
			return err
		}
	}
	j, err := r.o.Jobs.Wait(ctx, **slot)
	if err != nil {
		return fmt.Errorf("wait for %s job %d: %w", kind, **slot, err)
	}
	if j.Status == model.JobIncomplete && !installerBroke(j) {
		// Go on: the updates that went in may need the reboot, and the
		// validation decides whether the server is healthy. The note makes
		// the deployment end as incomplete.
		r.mu.Lock()
		sr.Error = fmt.Sprintf("%s job %d incomplete: %s", kind, j.ID, j.Error)
		r.mu.Unlock()
		return nil
	}
	if j.Status != model.JobSucceeded {
		msg := j.Error
		if msg == "" {
			msg = string(j.Status)
		}
		return fmt.Errorf("%s job %d %s: %s", kind, j.ID, j.Status, msg)
	}
	return nil
}

// installerBroke reports whether an incomplete install ended because the
// package manager itself broke off (jobs.InstallJobResult.Error). Its state is
// unknown then, so the server must not be rebooted.
func installerBroke(j model.Job) bool {
	var res struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(j.Result, &res) != nil || res.Error != ""
}

// --- phase 1: snapshot + install for every server ---

// installPhase runs snapshot and install on all servers, at most
// MaxParallel at a time. It finishes completely before any reboot so the
// slow part (downloading and installing) can happen outside the window.
func (r *run) installPhase(ctx context.Context) error {
	limit := r.d.Plan.MaxParallel
	if limit <= 0 {
		limit = len(r.d.Servers)
	}
	sem := make(chan struct{}, max(limit, 1))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for _, s := range r.d.Servers {
		sr := r.servers[s.ServerID]
		switch sr.Stage {
		case StagePending, StageSnapshot, StageInstall:
		default:
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return errAborted
		}
		// Gate after acquiring the slot so a failure on a running server
		// is counted before we decide to start the next one.
		if sr.Stage == StagePending {
			if reason := r.gate(ctx); reason != "" {
				<-sem
				if err := r.skip(ctx, sr, reason); err != nil {
					return err
				}
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := r.installServer(ctx, sr); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return errAborted
	}
	return firstErr
}

// snapCtx carries the plan's "snapshot all" override to the Snapshotter.
func (r *run) snapCtx(ctx context.Context) context.Context {
	if r.d.Plan.EffectiveSnapshotMode() == SnapshotAll {
		return WithSnapshotAll(ctx)
	}
	return ctx
}

func (r *run) installServer(ctx context.Context, sr *ServerRun) error {
	p := r.d.Plan
	if sr.Stage == StagePending {
		next := StageInstall
		if p.Snapshot {
			next = StageSnapshot
		}
		if err := r.setStage(ctx, sr, next); err != nil {
			return err
		}
	}
	if sr.Stage == StageSnapshot {
		if sr.SnapshotID == nil && sr.SnapshotNote == "" {
			sid, err := r.takeSnapshot(ctx, sr.ServerID)
			unprotected, by := p.mayGoUnprotected(sr.ServerID, r.d.StartedBy)
			switch {
			case err == nil:
				r.mu.Lock()
				sr.SnapshotID = &sid
				r.mu.Unlock()
			case errors.Is(err, ErrSnapshotDisabled):
				// The server's policy is "none": an explicit opt-out, so
				// snapshot_required does not apply. Say so on its row.
				r.mu.Lock()
				sr.SnapshotNote = "installed without a snapshot: its snapshot policy is none"
				r.mu.Unlock()
			case errors.Is(err, ErrSnapshotUnavailable) && unprotected:
				// snapshot_required=false, or accepted at the start: install unprotected, and say so
				// on the server's row so nobody assumes a rollback exists.
				r.mu.Lock()
				sr.SnapshotNote = "installed without a snapshot" + by + ": " + err.Error()
				r.mu.Unlock()
			case errors.Is(err, ErrSnapshotUnavailable):
				return r.fail(ctx, sr, fmt.Errorf("snapshot required: %w", err))
			default:
				return r.fail(ctx, sr, fmt.Errorf("snapshot: %w", err))
			}
		}
		if err := r.setStage(ctx, sr, StageInstall); err != nil {
			return err
		}
	}
	// Capture state for the post-reboot validation. Only for servers that
	// can reboot, and only before the install has started.
	if !sr.Captured && sr.InstallJobID == nil && len(p.Captures) > 0 && p.Reboot != RebootNever {
		var out strings.Builder
		for _, ref := range p.Captures {
			o, err := r.o.Validator.RunHook(ctx, sr.ServerID, ref)
			fmt.Fprintf(&out, "== capture script %d v%d\n%s", ref.ScriptID, ref.Version, o)
			if err != nil {
				r.mu.Lock()
				sr.CaptureOutput = out.String()
				r.mu.Unlock()
				return r.fail(ctx, sr, fmt.Errorf("capture script %d: %w", ref.ScriptID, err))
			}
		}
		r.mu.Lock()
		sr.Captured, sr.CaptureOutput = true, out.String()
		r.mu.Unlock()
		if err := r.setStage(ctx, sr, StageInstall); err != nil {
			return err
		}
	}
	install := p.Install
	if sr.InstallJobID == nil && r.o.Baselines != nil {
		// Holds, and baselines when the plan applies them, decide the
		// package list from the last scan. A blocked baseline entry fails
		// the server here, before anything is installed.
		var nothing bool
		var err error
		install, _, nothing, err = r.o.Baselines.Prepare(ctx, r.d.ID, sr.ServerID, p.Install, p.ApplyBaselines, p.BaselinePins[sr.ServerID])
		if err != nil {
			return r.fail(ctx, sr, err)
		}
		if nothing {
			return r.afterInstall(ctx, sr)
		}
	}
	first := install
	first.UntilCaughtUp, first.NoReboot = false, false
	if err := r.job(ctx, sr, &sr.InstallJobID, model.JobInstall, first); err != nil {
		return r.fail(ctx, sr, err)
	}
	if p.Install.UntilCaughtUp && p.Reboot == RebootNever {
		if err := r.catchUp(ctx, sr, true); err != nil {
			return r.fail(ctx, sr, err)
		}
	}
	return r.afterInstall(ctx, sr)
}

// afterInstall re-scans when the plan reboots only if required, then waits
// for the reboot window.
func (r *run) afterInstall(ctx context.Context, sr *ServerRun) error {
	p := r.d.Plan
	// A fresh scan after installing tells us whether this server needs a
	// reboot (only relevant for if_required).
	if p.Reboot == RebootIfRequired {
		if err := r.job(ctx, sr, &sr.ScanJobID, model.JobScan, struct{}{}); err != nil {
			return r.fail(ctx, sr, err)
		}
	}
	return r.setStage(ctx, sr, StageWaitingWindow)
}

// --- phase 2: reboot waves ---

// rebootPhase walks the planner's waves in order. A wave starts only when
// every server of the previous wave reached a final stage, and a server
// is skipped when one of its prerequisites did not end "done".
func (r *run) rebootPhase(ctx context.Context) error {
	for wi, wave := range r.d.Waves {
		var todo []*ServerRun
		for _, id := range wave {
			sr := r.servers[id]
			if sr == nil || sr.Stage.Final() {
				continue
			}
			if sr.Stage == StageWaitingWindow {
				if reason := r.blockedBy(sr.ServerID); reason != "" {
					if err := r.skip(ctx, sr, reason); err != nil {
						return err
					}
					continue
				}
				if reason := r.gate(ctx); reason != "" {
					if err := r.skip(ctx, sr, reason); err != nil {
						return err
					}
					continue
				}
			}
			todo = append(todo, sr)
		}
		if len(todo) == 0 {
			continue
		}
		var wg sync.WaitGroup
		errs := make([]error, len(todo))
		for i, sr := range todo {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = r.rebootServer(ctx, sr)
			}()
		}
		wg.Wait()
		if ctx.Err() != nil {
			return errAborted
		}
		if err := errors.Join(errs...); err != nil {
			return fmt.Errorf("wave %d: %w", wi, err)
		}
	}
	return nil
}

// blockedBy returns a skip reason if any prerequisite did not finish done.
func (r *run) blockedBy(id int64) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var bad []string
	for _, p := range r.d.Prereqs[id] {
		if ps := r.servers[p]; ps != nil && ps.Stage != StageDone {
			bad = append(bad, fmt.Sprintf("%d (%s)", p, ps.Stage))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "reboot dependency not healthy: server " + strings.Join(bad, ", ")
}

func (r *run) rebootServer(ctx context.Context, sr *ServerRun) error {
	p := r.d.Plan
	if sr.Stage == StageWaitingWindow {
		need, err := r.needsReboot(ctx, sr.ServerID)
		if err != nil {
			return r.fail(ctx, sr, err)
		}
		// Updates left over after the first install are applied after a
		// reboot, inside the window and with the cluster drained.
		if !need && p.Install.UntilCaughtUp && p.Reboot != RebootNever {
			if need, err = r.hasPending(ctx, sr.ServerID); err != nil {
				return r.fail(ctx, sr, err)
			}
		}
		next := StageValidate
		if need {
			if err := r.waitWindow(ctx, sr.ServerID); err != nil {
				if errors.Is(err, errCancelled) {
					return r.skip(ctx, sr, "deployment cancelled")
				}
				return err
			}
			// HA clusters: wait for a free slot, give up if a peer failed,
			// then drain the node before it goes down.
			release, reason, err := r.enterClusters(ctx, sr.ServerID, true)
			if err != nil {
				return err
			}
			defer release()
			if reason == "" {
				reason = r.gate(ctx) // the wait may have been long
			}
			if reason != "" {
				return r.skip(ctx, sr, reason)
			}
			if out, err := r.hook(ctx, sr.ServerID, "drain"); err != nil {
				// Best effort to undo a half-done drain; the node is not
				// rebooted and the cluster stops here.
				rout, _ := r.hook(ctx, sr.ServerID, "resume")
				r.mu.Lock()
				sr.Output = out + rout
				r.mu.Unlock()
				return r.fail(ctx, sr, err)
			}
			next = StageReboot
		}
		if err := r.setStage(ctx, sr, next); err != nil {
			return err
		}
	} else if sr.Stage == StageReboot || (sr.RebootJobID != nil && (sr.Stage == StageValidate || sr.Stage == StageRevert)) {
		// Resumed mid-reboot after a restart: this node is already down
		// (or coming back), so it holds its cluster slots again.
		release, _, err := r.enterClusters(ctx, sr.ServerID, false)
		if err != nil {
			return err
		}
		defer release()
	}
	if sr.Stage == StageReboot {
		if err := r.job(ctx, sr, &sr.RebootJobID, model.JobReboot, struct{}{}); err != nil {
			return r.fail(ctx, sr, err)
		}
		r.mu.Lock()
		sr.Rebooted = true
		r.mu.Unlock()
		if p.Install.UntilCaughtUp {
			if err := r.catchUp(ctx, sr, false); err != nil {
				return r.validationFailed(ctx, sr, "", err)
			}
		}
		if err := r.o.Validator.HealthCheck(ctx, sr.ServerID, p.HealthCheckTimeout()); err != nil {
			return r.validationFailed(ctx, sr, "", err)
		}
		// HA cluster nodes must stay up a while before they count as back
		// (a node that crashes again a minute later is not "online").
		if d := r.settle(sr.ServerID); d > 0 {
			if err := r.o.Sleep(ctx, d); err != nil {
				return errAborted
			}
			if err := r.o.Validator.HealthCheck(ctx, sr.ServerID, p.HealthCheckTimeout()); err != nil {
				return r.validationFailed(ctx, sr, "", fmt.Errorf("not up %s after reboot: %w", d, err))
			}
		}
		if err := r.setStage(ctx, sr, StageValidate); err != nil {
			return err
		}
	}
	if sr.Stage == StageValidate {
		out, err := r.o.Validator.Validate(ctx, sr.ServerID, p)
		if err != nil {
			return r.validationFailed(ctx, sr, out, err)
		}
		// Cluster health check, on top of the plan's own validation.
		if sr.RebootJobID != nil {
			vout, err := r.hook(ctx, sr.ServerID, "validation")
			out += vout
			if err != nil {
				return r.validationFailed(ctx, sr, out, err)
			}
		}
		// Rejoin the cluster only after the node proved healthy. The
		// reboot job id marks "this node was drained" across restarts.
		if sr.RebootJobID != nil {
			hout, err := r.hook(ctx, sr.ServerID, "resume")
			out += hout
			if err != nil {
				r.mu.Lock()
				sr.Output = out
				r.mu.Unlock()
				return r.fail(ctx, sr, err)
			}
		}
		r.mu.Lock()
		sr.Output = out
		r.mu.Unlock()
		return r.setStage(ctx, sr, StageDone)
	}
	if sr.Stage == StageRevert {
		return r.revert(ctx, sr)
	}
	return nil
}

// validationFailed reverts (if configured and a snapshot exists) and then
// marks the server failed. Reverting puts the server back where it was
// before the install, which is safer than leaving a half-working host.
func (r *run) validationFailed(ctx context.Context, sr *ServerRun, out string, verr error) error {
	if ctx.Err() != nil {
		return errAborted
	}
	r.mu.Lock()
	sr.Output, sr.Error = out, verr.Error()
	r.mu.Unlock()
	if r.d.Plan.RevertOnFailure && sr.SnapshotID != nil {
		if err := r.setStage(ctx, sr, StageRevert); err != nil {
			return err
		}
		return r.revert(ctx, sr)
	}
	return r.fail(ctx, sr, verr)
}

func (r *run) revert(ctx context.Context, sr *ServerRun) error {
	cause := sr.Error
	if r.o.Snapshots == nil {
		return r.fail(ctx, sr, fmt.Errorf("%s; revert impossible: no snapshot provider", cause))
	}
	if err := r.o.Snapshots.Revert(ctx, *sr.SnapshotID); err != nil {
		return r.fail(ctx, sr, fmt.Errorf("%s; revert failed: %v", cause, err))
	}
	r.mu.Lock()
	sr.Reverted = true
	r.mu.Unlock()
	return r.fail(ctx, sr, fmt.Errorf("%s; reverted to snapshot %d", cause, *sr.SnapshotID))
}

func (r *run) needsReboot(ctx context.Context, id int64) (bool, error) {
	switch r.d.Plan.Reboot {
	case RebootAlways:
		return true, nil
	case RebootIfRequired:
		s, err := r.o.Inventory.GetServer(ctx, id)
		if err != nil {
			return false, fmt.Errorf("read reboot-required flag: %w", err)
		}
		return s.RebootRequired, nil
	}
	return false, nil
}

// hasPending reports whether the server's last scan still lists updates the
// plan installs.
func (r *run) hasPending(ctx context.Context, id int64) (bool, error) {
	s, err := r.o.Inventory.GetServer(ctx, id)
	if err != nil {
		return false, fmt.Errorf("read pending updates: %w", err)
	}
	if r.d.Plan.Install.SecurityOnly {
		return s.SecurityUpdates > 0, nil
	}
	return s.PendingUpdates > 0, nil
}

// catchUp runs one install job that repeats install, reboot and scan until
// nothing is left. It does nothing when nothing is pending.
func (r *run) catchUp(ctx context.Context, sr *ServerRun, noReboot bool) error {
	if sr.CatchUpJobID == nil {
		more, err := r.hasPending(ctx, sr.ServerID)
		if err != nil || !more {
			return err
		}
	}
	params := r.d.Plan.Install
	params.NoReboot = noReboot
	return r.job(ctx, sr, &sr.CatchUpJobID, model.JobInstall, params)
}

var errCancelled = errors.New("cancelled")

// waitWindow blocks until the plan's reboot window is open. It wakes at
// least every PollInterval to notice a cancel request.
func (r *run) waitWindow(ctx context.Context, serverID int64) error {
	w := r.d.Plan.RebootWindow
	if w == nil {
		return nil
	}
	if w.PerServer() {
		srv, err := r.o.Inventory.GetServer(ctx, serverID)
		if err != nil {
			return fmt.Errorf("read server time zone: %w", err)
		}
		pinned := w.ForServer(srv.Timezone)
		w = &pinned
	}
	for {
		now := r.o.Now()
		if w.Contains(now) {
			return nil
		}
		if r.cancelled(ctx) {
			return errCancelled
		}
		open, _ := w.NextOpen(now)
		if err := r.o.Sleep(ctx, min(open.Sub(now), r.o.PollInterval)); err != nil {
			return errAborted
		}
	}
}

// finish computes the overall result once every server is final.
func (r *run) finish(ctx context.Context) error {
	cancelled := r.cancelled(ctx)
	var failed, skipped, incomplete int
	for _, s := range r.d.Servers {
		sr := r.servers[s.ServerID]
		if !sr.Stage.Final() {
			reason := "not run"
			if cancelled {
				reason = "deployment cancelled"
			}
			if err := r.skip(ctx, sr, reason); err != nil {
				return err
			}
		}
		switch sr.Stage {
		case StageFailed:
			failed++
		case StageSkipped:
			skipped++
		case StageDone:
			if sr.Error != "" {
				incomplete++
			}
		}
	}
	status, msg := DeploySucceeded, ""
	switch {
	case cancelled:
		status, msg = DeployCancelled, "cancelled"
	case failed > 0:
		status = DeployFailed
		msg = fmt.Sprintf("%d of %d servers failed, %d skipped", failed, len(r.d.Servers), skipped)
		if r.halted() {
			msg += "; rollout halted at max_failures"
		}
	case incomplete > 0:
		status = DeployIncomplete
		msg = fmt.Sprintf("on %d of %d servers some updates did not install", incomplete, len(r.d.Servers))
	}
	if err := r.o.Repo.SetDeploymentStatus(ctx, r.d.ID, status, msg); err != nil {
		return err
	}
	if status == DeploySucceeded && r.o.Publisher != nil {
		r.o.Publisher.Succeeded(ctx, r.d)
	}
	return nil
}
