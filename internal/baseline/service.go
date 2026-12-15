package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
)

// Servers is what the service needs from the inventory.
type Servers interface {
	GetServer(ctx context.Context, id int64) (model.Server, error)
	GetGroup(ctx context.Context, id int64) (model.Group, error)
	ListUpdates(ctx context.Context, serverID int64) ([]model.Update, error)
	ListPackages(ctx context.Context, serverID int64, query string) ([]model.Package, error)
}

// Pins maps server id -> baseline id -> revision: the revisions a
// deployment resolved when it started.
type Pins map[int64]map[int64]int

// Service resolves baselines for servers and prepares install jobs.
type Service struct {
	Store   *Store
	Servers Servers
	// Enqueue starts jobs (stage jobs); nil turns staging off.
	Enqueue func(ctx context.Context, j model.Job) (model.Job, error)
	// CacheEnabled says whether the patch cache is configured: stage jobs
	// then copy the files they download into it.
	CacheEnabled bool

	retrying sync.Map // server ids with a lock sync waiting (syncLater)
}

// Applied is one baseline that reaches a server.
type Applied struct {
	Source
	Via        string `json:"via"`    // "server" or the group's id
	Pinned     bool   `json:"pinned"` // the assignment pins this revision
	NotForThis bool   `json:"not_applicable"`
}

// resolve lists the baselines reaching a server with the revision to use.
// A deployment's pins win, then an assignment's pinned revision (the
// server's own assignment before a group's), then the newest revision.
func (s *Service) resolve(ctx context.Context, srv model.Server, pins map[int64]int) ([]Applied, error) {
	asg, err := s.Store.ServerAssignments(ctx, srv.ID, srv.GroupIDs)
	if err != nil {
		return nil, err
	}
	// Server-level assignments first so they win over group ones.
	sort.SliceStable(asg, func(i, j int) bool { return asg[i].ServerID != nil && asg[j].ServerID == nil })
	seen := map[int64]bool{}
	var out []Applied
	for _, a := range asg {
		if seen[a.BaselineID] {
			continue
		}
		seen[a.BaselineID] = true
		b, err := s.Store.GetBaseline(ctx, a.BaselineID)
		if err != nil {
			return nil, err
		}
		rev := 0
		if r, ok := pins[b.ID]; ok {
			rev = r
		} else if a.PinnedRev != nil {
			rev = *a.PinnedRev
		}
		r, err := s.Store.GetRevision(ctx, b.ID, rev)
		if err != nil {
			return nil, fmt.Errorf("baseline %s rev %d: %w", b.Name, rev, err)
		}
		via := "server"
		if a.GroupID != nil {
			via = fmt.Sprintf("group:%d", *a.GroupID)
		}
		src := Source{BaselineID: b.ID, Name: b.Name, Rev: r.Rev, Kind: b.Kind, CacheMode: b.CacheMode, NativeEnforce: b.NativeEnforce}
		mine := EntriesFor(r.Entries, srv)
		src.Foreign = len(r.Entries) > 0 && len(mine) == 0
		for _, e := range mine {
			if e.Name == ReleaseEntry {
				src.Release = e.Version
			} else {
				src.Entries = append(src.Entries, e)
			}
		}
		if b.Kind.Exact() {
			if src.Cached, err = s.Store.CacheForRevision(ctx, b.ID, r.Rev); err != nil {
				return nil, err
			}
		}
		out = append(out, Applied{
			Source: src,
			Via:    via, Pinned: a.PinnedRev != nil,
			NotForThis: !b.AppliesTo(srv),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func sources(as []Applied) []Source {
	var out []Source
	for _, a := range as {
		if !a.NotForThis {
			out = append(out, a.Source)
		}
	}
	return out
}

// PinRevisions freezes, for each server, the revision of every baseline
// that reaches it. A deployment calls it once at start.
func (s *Service) PinRevisions(ctx context.Context, serverIDs []int64) (map[int64]map[int64]int, error) {
	out := map[int64]map[int64]int{}
	for _, id := range serverIDs {
		srv, err := s.Servers.GetServer(ctx, id)
		if err != nil {
			return nil, err
		}
		as, err := s.resolve(ctx, srv, nil)
		if err != nil {
			return nil, err
		}
		if len(as) == 0 {
			continue
		}
		m := map[int64]int{}
		for _, a := range as {
			m[a.BaselineID] = a.Rev
		}
		out[id] = m
	}
	return out, nil
}

// Effective is a server's baselines, holds and what they decide today.
type Effective struct {
	Baselines []Applied  `json:"baselines"`
	Holds     []Hold     `json:"holds"`
	Decisions []Decision `json:"decisions"`
}

// Effective computes the "why is this held back" view for a server.
func (s *Service) Effective(ctx context.Context, serverID int64) (Effective, error) {
	srv, err := s.Servers.GetServer(ctx, serverID)
	if err != nil {
		return Effective{}, err
	}
	as, err := s.resolve(ctx, srv, nil)
	if err != nil {
		return Effective{}, err
	}
	holds, err := s.Store.ServerHolds(ctx, serverID, srv.GroupIDs)
	if err != nil {
		return Effective{}, err
	}
	ups, err := s.Servers.ListUpdates(ctx, serverID)
	if err != nil {
		return Effective{}, err
	}
	pk, err := s.Servers.ListPackages(ctx, serverID, "")
	if err != nil {
		return Effective{}, err
	}
	eff := Effective{Baselines: as, Holds: holds, Decisions: Evaluate(sources(as), pk, ups, holds)}
	if _, _, rd := releaseDecision(as, srv); rd != nil {
		eff.Decisions = append([]Decision{*rd}, eff.Decisions...)
	}
	if eff.Baselines == nil {
		eff.Baselines = []Applied{}
	}
	if eff.Decisions == nil {
		eff.Decisions = []Decision{}
	}
	return eff, nil
}

// Prepare turns a plan's install parameters into the ones a server's
// install job runs with. Holds always apply. When apply is true the
// server's baselines decide the package list; a blocked entry returns an
// error so the server fails before anything changes. nothing reports that
// there is no install left to run.
func (s *Service) Prepare(ctx context.Context, deploymentID, serverID int64, p model.InstallParams, apply bool, pins map[int64]int) (out model.InstallParams, note string, nothing bool, err error) {
	srv, err := s.Servers.GetServer(ctx, serverID)
	if err != nil {
		return p, "", false, err
	}
	as, err := s.resolve(ctx, srv, pins)
	if err != nil {
		return p, "", false, err
	}
	holds, err := s.Store.ServerHolds(ctx, serverID, srv.GroupIDs)
	if err != nil {
		return p, "", false, err
	}
	denies := denyRules(sources(as))
	if !apply && len(holds) == 0 && len(denies) == 0 {
		return p, "", false, nil
	}
	ups, err := s.Servers.ListUpdates(ctx, serverID)
	if err != nil {
		return p, "", false, err
	}
	if !apply {
		np, skipped := ApplyHolds(p, ups, holds, denies)
		if len(skipped) == 0 {
			return p, "", false, nil
		}
		note = "left out (held or do-not-install): " + strings.Join(skipped, ", ")
		return np, note, len(np.Packages) == 0, nil
	}
	pk, err := s.Servers.ListPackages(ctx, serverID, "")
	if err != nil {
		return p, "", false, err
	}
	if pin, move, rd := releaseDecision(as, srv); rd != nil {
		if move && (len(holds) > 0 || len(denies) > 0) {
			rd.Action, rd.Reason = ActionBlocked, "holds and do-not-install entries cannot be applied while moving to a release; release them first"
		}
		rec := RunRecord{DeploymentID: deploymentID, ServerID: serverID, Revisions: map[string]int{}, Decisions: []Decision{*rd}}
		if !move {
			rec.Decisions = append(rec.Decisions, Evaluate(sources(as), pk, ups, holds)...)
		}
		for _, a := range as {
			rec.Revisions[a.Name] = a.Rev
		}
		if deploymentID > 0 {
			if err := s.Store.SaveRun(ctx, rec); err != nil {
				return p, "", false, err
			}
		}
		if rd.Action == ActionBlocked {
			return p, "", false, fmt.Errorf("baseline preflight failed, nothing was changed: release %s: %s", rd.Want, rd.Reason)
		}
		if move {
			p.Release, p.Packages, p.SecurityOnly, p.Files = pin, nil, false, nil
			return p, fmt.Sprintf("moving to release %s and installing all of its updates; package versions are checked by the scan afterwards", pin), false, nil
		}
	}
	ds := Evaluate(sources(as), pk, ups, holds)
	rec := RunRecord{DeploymentID: deploymentID, ServerID: serverID, Revisions: map[string]int{}, Decisions: ds}
	for _, a := range as {
		rec.Revisions[a.Name] = a.Rev
	}
	if deploymentID > 0 {
		if err := s.Store.SaveRun(ctx, rec); err != nil {
			return p, "", false, err
		}
	}
	if bl := Blocked(ds); len(bl) > 0 {
		var parts []string
		for _, d := range bl {
			parts = append(parts, fmt.Sprintf("%s %s: %s", d.Name, d.Want, d.Reason))
		}
		return p, "", false, fmt.Errorf("baseline preflight failed, nothing was changed: %s", strings.Join(parts, "; "))
	}
	names := installNames(ds, ups)
	p.Packages, p.SecurityOnly, p.Files = names, false, nil
	for _, d := range ds {
		if d.Action == ActionInstall && d.From == "cache" && d.File != nil {
			p.Files = append(p.Files, *d.File)
		}
	}
	if len(names)+len(p.Files) == 0 {
		return p, "already at the baseline versions", true, nil
	}
	return p, fmt.Sprintf("installing %d package(s) from repositories and %d from the patch cache", len(names), len(p.Files)), false, nil
}

// Alert is one decision that needs attention on one server.
type Alert struct {
	ServerID int64    `json:"server_id"`
	Baseline string   `json:"baseline"` // "name rev N"
	Decision Decision `json:"decision"`
}

// Alerts evaluates every server that a baseline reaches (directly or
// through a group) and returns the decisions that need attention: a denied
// version installed, a floor that cannot be met, a hold the minimum lifted,
// or an entry that blocks a plan. baselineID 0 means all baselines.
func (s *Service) Alerts(ctx context.Context, baselineID int64) ([]Alert, error) {
	bs, err := s.Store.ListBaselines(ctx)
	if err != nil {
		return nil, err
	}
	servers := map[int64]bool{}
	for _, b := range bs {
		if baselineID != 0 && b.ID != baselineID {
			continue
		}
		as, err := s.Store.ListAssignments(ctx, b.ID)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if a.ServerID != nil {
				servers[*a.ServerID] = true
			} else if a.GroupID != nil {
				g, err := s.Servers.GetGroup(ctx, *a.GroupID)
				if err != nil {
					continue
				}
				for _, id := range g.ServerIDs {
					servers[id] = true
				}
			}
		}
	}
	ids := make([]int64, 0, len(servers))
	for id := range servers {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var out []Alert
	prefix := map[string]int64{}
	byID := map[int64]Baseline{}
	for _, b := range bs {
		prefix[b.Name] = b.ID
		byID[b.ID] = b
	}
	for _, id := range ids {
		eff, err := s.Effective(ctx, id)
		if err != nil {
			continue
		}
		for _, d := range eff.Decisions {
			if !d.Alert && d.Action != ActionBlocked {
				continue
			}
			label := d.Baseline
			if d.Cause != "" {
				label = d.Cause
			}
			name, _, _ := strings.Cut(label, " rev ")
			if baselineID != 0 && prefix[name] != baselineID {
				continue
			}
			out = append(out, Alert{ServerID: id, Baseline: label, Decision: d})
		}
		srv := srvOf(ctx, s.Servers, id)
		for _, a := range eff.Baselines {
			if baselineID != 0 && a.BaselineID != baselineID {
				continue
			}
			b, ok := byID[a.BaselineID]
			if !ok {
				continue
			}
			ps := Problems(b, a.Entries, srv)
			if a.Foreign && b.AppliesTo(srv) {
				ps = append(ps, foreignProblem(b, srv))
			}
			for _, p := range ps {
				out = append(out, Alert{ServerID: id, Baseline: fmt.Sprintf("%s rev %d", a.Name, a.Rev), Decision: Decision{
					Name: "(whole baseline)", Baseline: fmt.Sprintf("%s rev %d", a.Name, a.Rev),
					Action: ActionMismatch, Reason: p.Message, Alert: true}})
			}
		}
	}
	return out, nil
}

// StageResult says which servers a stage request reached.
type StageResult struct {
	Queued  []int64  `json:"queued"`
	Skipped []string `json:"skipped"`
}

// Stage queues a download-only job for each server that follows the
// baseline's newest revision (or the given servers), carrying the packages
// of that revision the server does not have yet.
func (s *Service) Stage(ctx context.Context, baselineID int64, only []int64, requestedBy string) (StageResult, error) {
	var res StageResult
	if s.Enqueue == nil {
		return res, errors.New("staging is not available")
	}
	b, err := s.Store.GetBaseline(ctx, baselineID)
	if err != nil {
		return res, err
	}
	if !b.Kind.Exact() {
		return res, errors.New("only standard and tracking baselines are staged")
	}
	rev, err := s.Store.GetRevision(ctx, baselineID, 0)
	if err != nil {
		return res, err
	}
	for _, e := range rev.Entries {
		if e.Name == ReleaseEntry {
			res.Skipped = append(res.Skipped, "this revision pins a release: its packages come with the release and are not staged")
			return res, nil
		}
	}
	targets, err := s.followers(ctx, baselineID)
	if err != nil {
		return res, err
	}
	allow := map[int64]bool{}
	for _, id := range only {
		allow[id] = true
	}
	for _, id := range targets {
		if len(only) > 0 && !allow[id] {
			continue
		}
		srv, err := s.Servers.GetServer(ctx, id)
		if err != nil {
			continue
		}
		if !b.AppliesTo(srv) {
			continue
		}
		pk, err := s.Servers.ListPackages(ctx, id, "")
		if err != nil {
			continue
		}
		var items []osdriver.StageItem
		if b.Kind == KindTracking {
			// A full package level: fetch only what this server will install.
			ups, err := s.Servers.ListUpdates(ctx, id)
			if err != nil {
				continue
			}
			holds, err := s.Store.ServerHolds(ctx, id, srv.GroupIDs)
			if err != nil {
				return res, err
			}
			items = trackedStageItems(EntriesFor(rev.Entries, srv), pk, ups, holds)
		} else {
			for _, e := range EntriesFor(rev.Entries, srv) {
				if inst, ok := findInstalled(pk, e); ok && inst.Version == e.Version {
					continue
				}
				items = append(items, osdriver.StageItem{Name: e.Name, Arch: e.Arch, Version: e.Version})
			}
		}
		if len(items) == 0 {
			if err := s.recordStaged(ctx, id, baselineID, rev.Rev, 0, 0); err != nil {
				return res, err
			}
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s: already has every version", srv.Name))
			continue
		}
		params, _ := json.Marshal(map[string]any{"items": items, "baseline_id": baselineID, "rev": rev.Rev, "capture": s.CacheEnabled && srv.OSFamily != "windows"})
		if _, err := s.Enqueue(ctx, model.Job{Kind: model.JobStage, ServerID: id, Params: params, RequestedBy: requestedBy}); err != nil {
			return res, err
		}
		res.Queued = append(res.Queued, id)
	}
	return res, nil
}

func (s *Service) recordStaged(ctx context.Context, server, baseline int64, rev, total, done int) error {
	raw, _ := json.Marshal([]string{})
	_, err := s.Store.DB.Exec(ctx, `INSERT INTO baseline_staging (server_id, baseline_id, rev, total, done, failures)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (server_id, baseline_id) DO UPDATE SET rev = $3, total = $4, done = $5, failures = $6, updated_at = now()`,
		server, baseline, rev, total, done, raw)
	return mapErr(err)
}

// followers returns the servers whose assignment follows the newest
// revision of a baseline.
func (s *Service) followers(ctx context.Context, baselineID int64) ([]int64, error) {
	as, err := s.Store.ListAssignments(ctx, baselineID)
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	var out []int64
	add := func(id int64) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, a := range as {
		if a.PinnedRev != nil {
			continue
		}
		if a.ServerID != nil {
			add(*a.ServerID)
		} else if a.GroupID != nil {
			if g, err := s.Servers.GetGroup(ctx, *a.GroupID); err == nil {
				for _, id := range g.ServerIDs {
					add(id)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func srvOf(ctx context.Context, sv Servers, id int64) model.Server {
	srv, _ := sv.GetServer(ctx, id)
	return srv
}
