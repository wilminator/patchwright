package deploy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

// A server with no snapshot source (no hypervisor target, no OS-level
// method) is failed before install by default, and installed with a note
// when the plan sets snapshot_required=false. Other snapshot errors always
// fail the server.
func TestSnapshotSelectionFallback(t *testing.T) {
	unavailable := fmt.Errorf("%w: server has no snapshot target", ErrSnapshotUnavailable)
	no := false
	yes := true
	for _, tc := range []struct {
		name     string
		required *bool
		err      error
		want     Stage
		install  bool
	}{
		{"default is required", nil, unavailable, StageFailed, false},
		{"explicitly required", &yes, unavailable, StageFailed, false},
		{"optional: install without", &no, unavailable, StageDone, true},
		{"policy none: skipped even when required", nil, fmt.Errorf("%w: off", ErrSnapshotDisabled), StageDone, true},
		{"policy none: skipped when optional", &no, fmt.Errorf("%w: off", ErrSnapshotDisabled), StageDone, true},
		{"provider error still fails", &no, errors.New("vcenter down"), StageFailed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(2)
			h.snap.fail = map[int64]error{2: tc.err}
			d := h.startAndRun(t, h.plan(t, DeploymentPlan{Snapshot: true, SnapshotRequired: tc.required, RevertOnFailure: true}))
			st := stages(d)
			if st[1] != StageDone || st[2] != tc.want {
				t.Fatalf("stages %v", st)
			}
			if got := h.jobs.count(model.JobInstall, 2) == 1; got != tc.install {
				t.Fatalf("install ran = %v, want %v", got, tc.install)
			}
			for _, s := range d.Servers {
				if s.ServerID != 2 {
					continue
				}
				if s.SnapshotID != nil {
					t.Fatalf("snapshot id set: %+v", s)
				}
				if tc.install && !strings.Contains(s.SnapshotNote, "installed without a snapshot") {
					t.Fatalf("note: %+v", s)
				}
				if !tc.install && !strings.Contains(s.Error, "snapshot") {
					t.Fatalf("error: %+v", s)
				}
			}
		})
	}
}

// No Snapshotter at all behaves like "unavailable" for every server.
func TestSnapshotOptionalWithoutSnapshotter(t *testing.T) {
	h := newHarness(1)
	no := false
	h.o.Snapshots = nil
	got := h.startAndRun(t, h.plan(t, DeploymentPlan{Snapshot: true, SnapshotRequired: &no}))
	if got.Status != DeploySucceeded || got.Servers[0].SnapshotNote == "" {
		t.Fatalf("%s %+v", got.Status, got.Servers)
	}
}
