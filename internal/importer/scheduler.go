package importer

import (
	"context"
	"time"
)

// RunScheduler re-syncs saved sources that have interval_minutes > 0
// until ctx ends. Call it once per process (cmd/patchwright starts it in
// a goroutine). It is safe to run in every replica: ClaimDueSource hands
// each due source to exactly one caller.
//
// A scheduled run always previews. With auto_add it then applies the
// "new" candidates using the source's default options; updates and
// conflicts are never applied unattended, because they change servers an
// admin already manages.
func (s *Service) RunScheduler(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		s.RunDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunDue runs every source that is due now and returns how many ran.
func (s *Service) RunDue(ctx context.Context) int {
	n := 0
	for ctx.Err() == nil {
		src, ok, err := s.Store.ClaimDueSource(ctx, s.now())
		if err != nil {
			s.log().Error("importer: claim due source", "err", err)
			return n
		}
		if !ok {
			return n
		}
		n++
		s.runScheduled(ctx, src)
	}
	return n
}

func (s *Service) runScheduled(ctx context.Context, src SourceConfig) {
	log := s.log().With("source", src.Name, "kind", src.Kind)
	prev, err := s.PreviewSource(ctx, src.ID, "system", "schedule")
	if err != nil {
		log.Warn("importer: scheduled preview failed", "err", err)
		return
	}
	log.Info("importer: scheduled preview", "summary", prev.Summary)
	if !src.AutoAdd || prev.Summary.New == 0 {
		return
	}
	var keys []string
	for _, it := range prev.Items {
		if it.Status == StatusNew {
			keys = append(keys, it.Key)
		}
	}
	id := src.ID
	run, err := s.Apply(ctx, ApplyRequest{SourceID: &id, RunID: prev.ID, Keys: keys, Actor: "system", Trigger: "schedule"})
	if err != nil {
		log.Warn("importer: scheduled auto-add failed", "err", err)
		return
	}
	log.Info("importer: scheduled auto-add", "summary", run.Summary)
}
