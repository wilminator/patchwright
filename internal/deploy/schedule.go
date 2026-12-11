package deploy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/robfig/cron/v3"

	// Embed the IANA time zone database so schedule TZs work in minimal
	// container images (distroless/alpine) that ship without /usr/share/zoneinfo.
	_ "time/tzdata"
)

// maxCronScan bounds how many cron firings NextRun inspects looking for one
// inside the maintenance window. Windows repeat weekly, so even a
// per-minute cron reaches any window within 7*24*60 = 10080 firings; 20k
// leaves headroom while keeping the "never matches" case fast.
const maxCronScan = 20_000

// ValidateSchedule checks a schedule's cron spec, TZ and window.
func ValidateSchedule(s Schedule) error {
	if s.PlanID <= 0 {
		return errors.New("plan_id is required")
	}
	if _, err := cron.ParseStandard(s.Cron); err != nil {
		return fmt.Errorf("cron: %w", err)
	}
	if _, err := loadTZ(s.TZ); err != nil {
		return err
	}
	if s.MaintenanceWindow != nil {
		if err := s.MaintenanceWindow.Validate(); err != nil {
			return fmt.Errorf("maintenance window: %w", err)
		}
	}
	return nil
}

// NextRun returns the first cron firing strictly after `after` that falls
// inside the maintenance window (if any). The cron expression is evaluated
// in the schedule's TZ, so "0 2 * * 6" means 02:00 local time even across
// daylight-saving changes.
func NextRun(s Schedule, after time.Time) (time.Time, error) {
	sched, err := cron.ParseStandard(s.Cron)
	if err != nil {
		return time.Time{}, fmt.Errorf("cron: %w", err)
	}
	loc, err := loadTZ(s.TZ)
	if err != nil {
		return time.Time{}, err
	}
	t := after.In(loc)
	for range maxCronScan {
		t = sched.Next(t)
		if t.IsZero() {
			break
		}
		if s.MaintenanceWindow == nil || s.MaintenanceWindow.PerServer() || s.MaintenanceWindow.Contains(t) {
			return t, nil
		}
	}
	return time.Time{}, errors.New("cron never fires inside the maintenance window")
}

// Starter is the part of *Orchestrator the scheduler uses.
type Starter interface {
	Start(ctx context.Context, planID int64, startedBy string, scheduleID *int64) (Deployment, error)
}

// Scheduler starts deployments when schedules come due.
//
// Every replica runs a Scheduler, but each tick first takes the
// SchedulerLockKey advisory lock without waiting; only the replica that gets
// it does anything that tick. That is simpler than leader election and
// still guarantees a schedule fires once, not once per replica.
//
// Missed firings (for example while Patchwright was down) are not replayed
// one by one: a schedule that is overdue fires once, then its next run is
// computed from "now". A firing is also skipped if the plan already has an
// active deployment, so a slow rollout never overlaps with itself.
type Scheduler struct {
	Repo     Repo
	Starter  Starter
	Locker   Locker
	Log      *slog.Logger
	Now      func() time.Time
	Interval time.Duration // default 30s
}

// Run ticks until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	interval := s.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			s.log().Error("deploy: scheduler tick", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Scheduler) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

func (s *Scheduler) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// Tick runs one scheduling pass. Exposed for tests.
func (s *Scheduler) Tick(ctx context.Context) error {
	unlock, ok, err := s.Locker.TryLock(ctx, SchedulerLockKey)
	if err != nil || !ok {
		return err
	}
	defer unlock()

	scheds, err := s.Repo.ListSchedules(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	var active map[int64]bool
	for _, sc := range scheds {
		if !sc.Enabled {
			continue
		}
		if sc.NextRunAt == nil {
			// Created before the next run could be computed (or edited
			// directly in the database): fill it in, don't fire.
			next, err := NextRun(sc, now)
			if err != nil {
				s.log().Warn("deploy: schedule has no next run", "schedule", sc.ID, "err", err)
				continue
			}
			sc.NextRunAt = &next
			if _, err := s.Repo.UpdateSchedule(ctx, sc); err != nil {
				return err
			}
			continue
		}
		if sc.NextRunAt.After(now) {
			continue
		}
		var nextPtr *time.Time
		if next, err := NextRun(sc, now); err == nil {
			nextPtr = &next
		}
		// A per-server window is applied to each server when the run starts.
		if sc.MaintenanceWindow != nil && !sc.MaintenanceWindow.PerServer() && !sc.MaintenanceWindow.Contains(now) {
			// Overdue, but the window has closed meanwhile: wait for the next one.
			if err := s.Repo.MarkScheduleRun(ctx, sc.ID, now, sc.LastDeploymentID, nextPtr); err != nil {
				return err
			}
			continue
		}
		if active == nil {
			active = map[int64]bool{}
			ds, err := s.Repo.ListActiveDeployments(ctx)
			if err != nil {
				return err
			}
			for _, d := range ds {
				if d.PlanID != nil {
					active[*d.PlanID] = true
				}
			}
		}
		var depID *int64
		if active[sc.PlanID] {
			s.log().Info("deploy: schedule skipped, plan already running", "schedule", sc.ID, "plan", sc.PlanID)
		} else {
			id := sc.ID
			d, err := s.Starter.Start(ctx, sc.PlanID, "schedule:"+sc.Name, &id)
			if err != nil {
				s.log().Error("deploy: scheduled start failed", "schedule", sc.ID, "err", err)
			} else {
				depID = &d.ID
				active[sc.PlanID] = true
			}
		}
		if err := s.Repo.MarkScheduleRun(ctx, sc.ID, now, depID, nextPtr); err != nil {
			return err
		}
	}
	return nil
}
