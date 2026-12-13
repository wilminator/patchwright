package deploy

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

type fakeBaselines struct {
	mu      sync.Mutex
	pins    map[int64]map[int64]int
	err     map[int64]error
	nothing map[int64]bool
	calls   map[int64]model.InstallParams
	applied map[int64]bool
}

func (f *fakeBaselines) PinRevisions(context.Context, []int64) (map[int64]map[int64]int, error) {
	return f.pins, nil
}

func (f *fakeBaselines) Prepare(_ context.Context, _, id int64, p model.InstallParams, apply bool, pins map[int64]int) (model.InstallParams, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls, f.applied = map[int64]model.InstallParams{}, map[int64]bool{}
	}
	f.applied[id] = apply
	if err := f.err[id]; err != nil {
		return p, "", false, err
	}
	p.Packages = []string{"curl"}
	f.calls[id] = p
	return p, "", f.nothing[id], nil
}

func TestBaselinesPinFailAndSkip(t *testing.T) {
	h := newHarness(3)
	fb := &fakeBaselines{
		pins:    map[int64]map[int64]int{1: {7: 3}},
		err:     map[int64]error{2: errors.New("baseline preflight failed")},
		nothing: map[int64]bool{3: true},
	}
	h.o.Baselines = fb
	p := h.plan(t, DeploymentPlan{ApplyBaselines: true, Reboot: RebootNever})
	d := h.startAndRun(t, p)
	if d.Plan.BaselinePins[1][7] != 3 {
		t.Errorf("pins not frozen into the deployment: %v", d.Plan.BaselinePins)
	}
	st := stages(d)
	if st[2] != StageFailed {
		t.Errorf("server 2 should fail its preflight: %v", st)
	}
	if h.jobs.count(model.JobInstall, 2) != 0 {
		t.Error("server 2 must not install after a failed preflight")
	}
	if h.jobs.count(model.JobInstall, 3) != 0 || st[3] != StageDone {
		t.Errorf("server 3 has nothing to install and should finish: %v", st)
	}
	if h.jobs.count(model.JobInstall, 1) != 1 || st[1] != StageDone {
		t.Errorf("server 1 should install: %v", st)
	}
	if got := fb.calls[1].Packages; len(got) != 1 || got[0] != "curl" || !fb.applied[1] {
		t.Errorf("params for server 1: %v applied=%v", got, fb.applied[1])
	}
}

func TestHoldsApplyWithoutBaselines(t *testing.T) {
	h := newHarness(1)
	fb := &fakeBaselines{}
	h.o.Baselines = fb
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Reboot: RebootNever}))
	if d.Status != DeploySucceeded || fb.applied[1] || d.Plan.BaselinePins != nil {
		t.Errorf("status %s applied=%v pins=%v", d.Status, fb.applied[1], d.Plan.BaselinePins)
	}
}

type fakePublisher struct {
	mu   sync.Mutex
	seen []int64
}

func (f *fakePublisher) Succeeded(_ context.Context, d Deployment) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, d.ID)
}

func TestPublisherHearsOnlyAboutSuccess(t *testing.T) {
	h := newHarness(1)
	pub := &fakePublisher{}
	h.o.Publisher = pub
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Reboot: RebootNever}))
	if d.Status != DeploySucceeded || len(pub.seen) != 1 || pub.seen[0] != d.ID {
		t.Fatalf("status %s seen %v", d.Status, pub.seen)
	}
	h2 := newHarness(1)
	pub2 := &fakePublisher{}
	h2.o.Publisher = pub2
	h2.o.Baselines = &fakeBaselines{err: map[int64]error{1: errors.New("no")}}
	d = h2.startAndRun(t, h2.plan(t, DeploymentPlan{ApplyBaselines: true, Reboot: RebootNever}))
	if d.Status != DeployFailed || len(pub2.seen) != 0 {
		t.Errorf("a failed deployment must not publish: %s %v", d.Status, pub2.seen)
	}
}
