package deploy

import (
	"context"
	"testing"
	"time"
)

func TestScheduleTargetsReplacePlanTargets(t *testing.T) {
	h := newHarness(3)
	ctx := context.Background()
	p := h.plan(t, DeploymentPlan{TargetGroupIDs: []int64{1}})
	sc, err := h.repo.CreateSchedule(ctx, Schedule{PlanID: p.ID, Name: "s", Cron: "0 2 * * *", Enabled: true, TargetServerIDs: []int64{2}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := h.o.Start(ctx, p.ID, "schedule:s", &sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Plan.TargetServerIDs; len(got) != 1 || got[0] != 2 || len(d.Plan.TargetGroupIDs) != 0 {
		t.Fatalf("plan targets not replaced: groups %v servers %v", d.Plan.TargetGroupIDs, got)
	}
	plain, err := h.o.Start(ctx, p.ID, "alice", nil)
	if err != nil || len(plain.Plan.TargetGroupIDs) != 1 {
		t.Fatalf("manual start must keep plan targets: %v %v", plain.Plan.TargetGroupIDs, err)
	}
}

func TestSnapshotModeDerivation(t *testing.T) {
	for _, tc := range []struct {
		p    DeploymentPlan
		want SnapshotMode
	}{
		{DeploymentPlan{Snapshot: true}, SnapshotDefault},
		{DeploymentPlan{}, SnapshotSkip},
		{DeploymentPlan{SnapshotMode: SnapshotAll}, SnapshotAll},
	} {
		if got := tc.p.EffectiveSnapshotMode(); got != tc.want {
			t.Errorf("%+v: got %s want %s", tc.p, got, tc.want)
		}
	}
	if SnapshotAllFrom(context.Background()) || !SnapshotAllFrom(WithSnapshotAll(context.Background())) {
		t.Fatal("snapshot-all context flag")
	}
}

func TestPerServerWindowFiltersTargets(t *testing.T) {
	h := newHarness(2)
	ctx := context.Background()
	// 11:00 UTC: 22:00 in Sydney (open), 11:00 in UTC (closed).
	h.o.Now = func() time.Time { return time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC) }
	a, b := h.inv.servers[1], h.inv.servers[2]
	a.Timezone, b.Timezone = "Australia/Sydney", "UTC"
	h.inv.servers[1], h.inv.servers[2] = a, b
	p := h.plan(t, DeploymentPlan{})
	win := &TimeWindow{Start: "20:00", End: "23:00", TZ: TZServer}
	sc, err := h.repo.CreateSchedule(ctx, Schedule{PlanID: p.ID, Name: "s", Cron: "0 * * * *", Enabled: true, MaintenanceWindow: win})
	if err != nil {
		t.Fatal(err)
	}
	d, err := h.o.Start(ctx, p.ID, "schedule:s", &sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Servers) != 1 || d.Servers[0].ServerID != 1 {
		t.Fatalf("expected only server 1, got %+v", d.Servers)
	}
}
