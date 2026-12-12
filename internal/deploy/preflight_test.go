package deploy

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot/undo"
)

// fakeSafety answers per server.
type fakeSafety struct {
	level map[int64]string
	undo  map[int64]undo.Report
}

func (f fakeSafety) Protection(_ context.Context, id int64) (string, string, error) {
	l := f.level[id]
	if l == "" {
		l = ProtectionFull
	}
	return l, "detail " + l, nil
}

func (f fakeSafety) Undo(_ context.Context, id int64, _ model.InstallParams) (undo.Report, error) {
	return f.undo[id], nil
}

var gone = undo.Report{Manager: "apt", Total: 133, NotUndoable: 93, Names: []string{"openssl 1"}}
var fine = undo.Report{Manager: "apt", Total: 5}

func TestPreflightMatrix(t *testing.T) {
	for _, tc := range []struct {
		name    string
		plan    DeploymentPlan
		level   string
		rep     undo.Report
		blocked bool
	}{
		{"full snapshot, updates gone: fine", DeploymentPlan{Snapshot: true}, ProtectionFull, gone, false},
		{"package snapshot, updates gone: blocked", DeploymentPlan{Snapshot: true}, ProtectionPackage, gone, true},
		{"no snapshot, updates gone: blocked", DeploymentPlan{Snapshot: true}, ProtectionNone, gone, true},
		{"no snapshot, all undoable: fine", DeploymentPlan{Snapshot: true}, ProtectionNone, fine, false},
		{"unknown undo counts as cannot", DeploymentPlan{Snapshot: true}, ProtectionNone, undo.Report{Unknown: true, Reason: "windows"}, true},
		{"policy none: explicit opt-out", DeploymentPlan{Snapshot: true}, ProtectionDisabled, gone, false},
		{"plan skip: explicit opt-out", DeploymentPlan{SnapshotMode: SnapshotSkip}, ProtectionNone, gone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(1)
			h.o.Safety = fakeSafety{level: map[int64]string{1: tc.level}, undo: map[int64]undo.Report{1: tc.rep}}
			pf, err := h.o.Preflight(context.Background(), tc.plan, 1)
			if err != nil {
				t.Fatal(err)
			}
			if pf.Blocked != tc.blocked {
				t.Fatalf("blocked = %v: %+v", pf.Blocked, pf)
			}
			if tc.blocked && !strings.Contains(pf.Reason, "93 of 133") && !tc.rep.Unknown {
				t.Fatalf("reason: %q", pf.Reason)
			}
		})
	}
}

func TestBlockedServerDoesNotInstallWithoutAcknowledgment(t *testing.T) {
	h := newHarness(2)
	h.o.Safety = fakeSafety{
		level: map[int64]string{2: ProtectionPackage},
		undo:  map[int64]undo.Report{2: gone},
	}
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Snapshot: true}))
	st := stages(d)
	if st[1] != StageDone || st[2] != StageFailed {
		t.Fatalf("stages %v", st)
	}
	if h.jobs.count(model.JobInstall, 2) != 0 {
		t.Fatal("blocked server was installed")
	}
	for _, s := range d.Servers {
		if s.ServerID == 2 && !strings.Contains(s.Error, "blocked") {
			t.Fatalf("error: %q", s.Error)
		}
	}
}

func TestAcknowledgedServerInstallsAndSaysSo(t *testing.T) {
	h := newHarness(2)
	h.o.Safety = fakeSafety{
		level: map[int64]string{2: ProtectionPackage},
		undo:  map[int64]undo.Report{2: gone},
	}
	p := h.plan(t, DeploymentPlan{Snapshot: true})
	ctx := context.Background()
	d, err := h.o.StartAck(ctx, p.ID, "alice", nil, []int64{2})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.o.Execute(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	d, _ = h.repo.GetDeployment(ctx, d.ID)
	if d.Status != DeploySucceeded || !d.Acknowledged(2) || d.Acknowledged(1) {
		t.Fatalf("%s ack=%v", d.Status, d.AckUnprotected)
	}
	for _, s := range d.Servers {
		if s.ServerID == 2 && !strings.Contains(s.SnapshotNote, "acknowledged by alice") {
			t.Fatalf("note: %q", s.SnapshotNote)
		}
		if s.ServerID == 1 && s.SnapshotNote != "" {
			t.Fatalf("server 1 note: %q", s.SnapshotNote)
		}
	}
}

func TestPreflightPlanListsEveryTarget(t *testing.T) {
	h := newHarness(3)
	h.o.Safety = fakeSafety{level: map[int64]string{3: ProtectionNone}, undo: map[int64]undo.Report{3: gone}}
	p := h.plan(t, DeploymentPlan{Snapshot: true})
	out := h.o.PreflightPlan(context.Background(), p, []int64{1, 2, 3})
	if len(out) != 3 || out[0].Blocked || !out[2].Blocked || out[2].ServerID != 3 {
		t.Fatalf("%+v", out)
	}
}
