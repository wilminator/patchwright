package deploy

import (
	"context"
	"testing"
	"time"
)

func TestNextRun(t *testing.T) {
	utc := func(s string) time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	sat := []time.Weekday{time.Saturday}
	cases := []struct {
		name  string
		s     Schedule
		after string
		want  string
	}{
		{"daily 02:00 utc", Schedule{Cron: "0 2 * * *"}, "2026-12-10T12:00:00Z", "2026-12-11T02:00:00Z"},
		// 02:00 in Berlin (UTC+1 in winter) is 01:00 UTC.
		{"tz", Schedule{Cron: "0 2 * * *", TZ: "Europe/Berlin"}, "2026-12-10T12:00:00Z", "2026-12-11T01:00:00Z"},
		// Summer: UTC+2.
		{"tz dst", Schedule{Cron: "0 2 * * *", TZ: "Europe/Berlin"}, "2026-07-10T12:00:00Z", "2026-07-11T00:00:00Z"},
		// Hourly cron, but only firings inside Saturday 22:00-23:59 count.
		{"window filters firings", Schedule{Cron: "0 * * * *", MaintenanceWindow: &TimeWindow{Weekdays: sat, Start: "22:00", End: "23:59"}},
			"2026-12-10T12:00:00Z", "2026-12-12T22:00:00Z"},
		{"strictly after", Schedule{Cron: "0 2 * * *"}, "2026-12-11T02:00:00Z", "2026-12-12T02:00:00Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NextRun(c.s, utc(c.after))
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(utc(c.want)) {
				t.Fatalf("got %s want %s", got.UTC(), c.want)
			}
		})
	}
	if _, err := NextRun(Schedule{Cron: "0 2 * * *", MaintenanceWindow: &TimeWindow{Start: "03:00", End: "04:00"}}, utc("2026-12-10T00:00:00Z")); err == nil {
		t.Fatal("expected never-in-window error")
	}
	if err := ValidateSchedule(Schedule{PlanID: 1, Cron: "not cron"}); err == nil {
		t.Fatal("expected cron error")
	}
}

type fakeStarter struct{ started []int64 }

func (f *fakeStarter) Start(_ context.Context, planID int64, _ string, _ *int64) (Deployment, error) {
	f.started = append(f.started, planID)
	return Deployment{ID: int64(len(f.started)) + 100}, nil
}

func TestSchedulerTick(t *testing.T) {
	ctx := context.Background()
	repo := NewMemRepo()
	p, _ := repo.CreatePlan(ctx, DeploymentPlan{Name: "nightly"})
	now := time.Date(2026, 12, 10, 1, 59, 0, 0, time.UTC)
	st := &fakeStarter{}
	locker := NewMemLocker()
	sch := &Scheduler{Repo: repo, Starter: st, Locker: locker, Now: func() time.Time { return now }}

	sc, _ := repo.CreateSchedule(ctx, Schedule{PlanID: p.ID, Name: "n", Cron: "0 2 * * *", Enabled: true})
	// First tick only computes next_run_at.
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	sc, _ = repo.GetSchedule(ctx, sc.ID)
	if sc.NextRunAt == nil || !sc.NextRunAt.Equal(time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)) || len(st.started) != 0 {
		t.Fatalf("next %v started %v", sc.NextRunAt, st.started)
	}
	// Due: fires once and advances.
	now = now.Add(2 * time.Minute)
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sch.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	sc, _ = repo.GetSchedule(ctx, sc.ID)
	if len(st.started) != 1 || sc.LastDeploymentID == nil || *sc.LastDeploymentID != 101 || !sc.NextRunAt.Equal(time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("started %v sched %+v", st.started, sc)
	}
	// Another replica holding the lock: nothing happens.
	unlock, _, _ := locker.TryLock(ctx, SchedulerLockKey)
	now = now.Add(24 * time.Hour)
	_ = sch.Tick(ctx)
	if len(st.started) != 1 {
		t.Fatal("ticked without the lock")
	}
	unlock()
	// Overlap protection: plan has an active deployment -> skipped.
	_, _ = repo.CreateDeployment(ctx, Deployment{PlanID: &p.ID, Status: DeployRunning})
	_ = sch.Tick(ctx)
	if len(st.started) != 1 {
		t.Fatal("started while plan already running")
	}
}
