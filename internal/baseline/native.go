package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

var kbLike = regexp.MustCompile(`(?i)^KB\d{4,8}$`)

// NativePlan is what a server's own package manager should be told: the
// locks to set and to clear, and the entries that cannot be enforced there.
type NativePlan struct {
	ServerID    int64               `json:"server_id"`
	Set         []osdriver.LockItem `json:"set"`
	Clear       []osdriver.LockItem `json:"clear"`
	Unsupported []string            `json:"unsupported"`
}

func lockKey(it osdriver.LockItem) string {
	return it.Kind + "\x00" + it.Name + "\x00" + it.Arch + "\x00" + it.Version
}

// desiredLocks lists the locks a server should have: native holds on the
// packages they match, and the entries of do-not-install baselines that
// opt in. Version ranges cannot be written into a package manager and are
// reported instead.
func (s *Service) desiredLocks(ctx context.Context, srv model.Server) (items []osdriver.LockItem, unsupported []string, err error) {
	seen := map[string]bool{}
	add := func(it osdriver.LockItem) {
		if !seen[lockKey(it)] {
			seen[lockKey(it)] = true
			items = append(items, it)
		}
	}
	windows := srv.OSFamily == "windows"
	holds, err := s.Store.ServerHolds(ctx, srv.ID, srv.GroupIDs)
	if err != nil {
		return nil, nil, err
	}
	var pk []model.Package
	for _, h := range holds {
		if !h.Native {
			continue
		}
		if windows {
			if kbLike.MatchString(h.Name) {
				add(osdriver.LockItem{Kind: osdriver.LockHold, Name: h.Name})
			} else {
				unsupported = append(unsupported, "hold "+h.Name+": Windows locks apply to KB numbers only")
			}
			continue
		}
		if pk == nil {
			if pk, err = s.Servers.ListPackages(ctx, srv.ID, ""); err != nil {
				return nil, nil, err
			}
		}
		for _, p := range pk {
			if h.Matches(p.Name, p.Version) {
				add(osdriver.LockItem{Kind: osdriver.LockHold, Name: p.Name, Arch: p.Arch})
			}
		}
	}
	as, err := s.resolve(ctx, srv, nil)
	if err != nil {
		return nil, nil, err
	}
	for _, a := range as {
		if a.NotForThis || a.Kind != KindDeny || !a.NativeEnforce {
			continue
		}
		for _, e := range a.Entries {
			switch {
			case isRange(e.Version):
				unsupported = append(unsupported, fmt.Sprintf("%s: %s %s is a version range", a.label(), e.Name, e.Version))
			case windows && !kbLike.MatchString(e.Name):
				unsupported = append(unsupported, fmt.Sprintf("%s: %s is not a KB number", a.label(), e.Name))
			case !windows && kbLike.MatchString(e.Name):
				unsupported = append(unsupported, fmt.Sprintf("%s: %s is a KB number", a.label(), e.Name))
			default:
				add(osdriver.LockItem{Kind: osdriver.LockDeny, Name: e.Name, Arch: e.Arch, Version: e.Version})
			}
		}
	}
	return items, unsupported, nil
}

// PlanNative compares what a server should have with what Patchwright has set.
func (s *Service) PlanNative(ctx context.Context, serverID int64) (NativePlan, error) {
	plan := NativePlan{ServerID: serverID, Set: []osdriver.LockItem{}, Clear: []osdriver.LockItem{}, Unsupported: []string{}}
	srv, err := s.Servers.GetServer(ctx, serverID)
	if err != nil {
		return plan, err
	}
	want, unsupported, err := s.desiredLocks(ctx, srv)
	if err != nil {
		return plan, err
	}
	plan.Unsupported = append(plan.Unsupported, unsupported...)
	have, err := s.Store.ListNativeLocks(ctx, serverID)
	if err != nil {
		return plan, err
	}
	has := map[string]bool{}
	for _, l := range have {
		it := osdriver.LockItem{Kind: l.Kind, Name: l.Name, Arch: l.Arch, Version: l.Version}
		has[lockKey(it)] = true
	}
	wanted := map[string]bool{}
	for _, it := range want {
		wanted[lockKey(it)] = true
		if !has[lockKey(it)] {
			plan.Set = append(plan.Set, it)
		}
	}
	for _, l := range have {
		it := osdriver.LockItem{Kind: l.Kind, Name: l.Name, Arch: l.Arch, Version: l.Version}
		if !wanted[lockKey(it)] {
			plan.Clear = append(plan.Clear, it)
		}
	}
	return plan, nil
}

// SyncNative queues a lock job for each server whose native locks differ
// from what its holds and baselines call for. Servers with nothing to change
// get no job.
func (s *Service) SyncNative(ctx context.Context, serverIDs []int64, requestedBy string) ([]int64, error) {
	if s.Enqueue == nil {
		return nil, errors.New("native locks are not available")
	}
	sort.Slice(serverIDs, func(i, j int) bool { return serverIDs[i] < serverIDs[j] })
	var queued []int64
	var last int64
	for _, id := range serverIDs {
		if id == last {
			continue
		}
		last = id
		plan, err := s.PlanNative(ctx, id)
		if err != nil {
			return queued, err
		}
		if len(plan.Set)+len(plan.Clear) == 0 {
			continue
		}
		params, _ := json.Marshal(map[string]any{"set": plan.Set, "clear": plan.Clear})
		if _, err := s.Enqueue(ctx, model.Job{Kind: model.JobLock, ServerID: id, Params: params, RequestedBy: requestedBy}); err != nil {
			if errors.Is(err, store.ErrConflict) {
				// The server is busy: the lock is still wanted, try again.
				s.syncLater(id, requestedBy)
				continue
			}
			return queued, err
		}
		queued = append(queued, id)
	}
	return queued, nil
}

// syncRetry is how long SyncNative waits before it tries a busy server again.
var syncRetry = 30 * time.Second

// syncLater syncs a busy server's locks later, once at a time per server. A
// restart forgets it; the next change to a hold or a baseline syncs again.
func (s *Service) syncLater(id int64, requestedBy string) {
	if _, waiting := s.retrying.LoadOrStore(id, true); waiting {
		return
	}
	time.AfterFunc(syncRetry, func() {
		s.retrying.Delete(id)
		if _, err := s.SyncNative(context.Background(), []int64{id}, requestedBy); err != nil {
			slog.Warn("baseline native lock sync", "server", id, "err", err)
		}
	})
}

// Applied records the outcome of a lock job (jobs.NativeLocks).
func (s *Service) Applied(ctx context.Context, serverID int64, set, cleared []osdriver.LockItem) error {
	return s.Store.RecordNativeLocks(ctx, serverID, set, cleared)
}

// ServersOfHold returns the servers a hold reaches.
func (s *Service) ServersOfHold(ctx context.Context, h Hold) []int64 {
	if h.ServerID != nil {
		return []int64{*h.ServerID}
	}
	if h.GroupID != nil {
		if g, err := s.Servers.GetGroup(ctx, *h.GroupID); err == nil {
			return g.ServerIDs
		}
	}
	return nil
}

// ServersOfBaseline returns every server a baseline is assigned to, directly or through groups.
func (s *Service) ServersOfBaseline(ctx context.Context, baselineID int64) []int64 {
	as, err := s.Store.ListAssignments(ctx, baselineID)
	if err != nil {
		return nil
	}
	var out []int64
	for _, a := range as {
		if a.ServerID != nil {
			out = append(out, *a.ServerID)
		} else if a.GroupID != nil {
			if g, err := s.Servers.GetGroup(ctx, *a.GroupID); err == nil {
				out = append(out, g.ServerIDs...)
			}
		}
	}
	return out
}
