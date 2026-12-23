package cveindex

import (
	"context"
	"time"
)

// RefreshMonths is how many recent months of Microsoft CVE data the nightly
// refresh re-reads (new patches also correct earlier months).
const RefreshMonths = 3

// Refresh re-imports every kind of CVE data an administrator has imported
// before. Nothing is downloaded for data that was never imported, so
// installations that are air-gapped, or do not want a feed, make no outside
// requests. Data imported less than minAge ago is left alone, so restarts
// do not repeat large downloads. Failures are logged and recorded (for
// advisories) and do not stop the other feeds.
func (s *Service) Refresh(ctx context.Context, now time.Time, minAge time.Duration) {
	warn := func(msg string, err error) {
		if s.Log != nil {
			s.Log.Warn(msg, "err", err)
		}
	}
	sts, err := s.Store.SyncStatuses(ctx)
	if err != nil {
		warn("cve refresh: list advisories", err)
	}
	var due []string
	for _, st := range sts {
		if st.LastError != "" || now.Sub(st.SyncedAt) >= minAge {
			due = append(due, st.Ecosystem)
		}
	}
	if len(due) > 0 {
		if err := s.SyncAdvisories(ctx, due); err != nil {
			warn("cve refresh: advisories", err)
		}
	}
	if at, ok, err := s.Store.MSRCSyncedAt(ctx); err != nil {
		warn("cve refresh: msrc status", err)
	} else if ok && now.Sub(at) >= minAge {
		if _, err := s.SyncMSRC(ctx, RecentMonths(now, RefreshMonths)); err != nil {
			warn("cve refresh: microsoft", err)
		}
	}
	if at, ok, err := s.Store.ExploitSyncedAt(ctx); err != nil {
		warn("cve refresh: exploit status", err)
	} else if ok && now.Sub(at) >= minAge {
		if _, err := s.SyncExploitDB(ctx); err != nil {
			warn("cve refresh: exploit index", err)
		}
	}
}

// Run refreshes after a short delay and then every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTimer(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rc, cancel := context.WithTimeout(ctx, 2*time.Hour)
		s.Refresh(rc, time.Now(), interval-2*time.Hour)
		cancel()
		t.Reset(interval)
	}
}
