package baseline

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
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
		out = append(out, Applied{
			Source: Source{BaselineID: b.ID, Name: b.Name, Rev: r.Rev, Kind: b.Kind, Entries: r.Entries},
			Via:    via, Pinned: a.PinnedRev != nil,
			NotForThis: b.OSFamily != "" && srv.OSFamily != "" && b.OSFamily != srv.OSFamily,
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
	p.Packages, p.SecurityOnly = names, false
	if len(names) == 0 {
		return p, "already at the baseline versions", true, nil
	}
	return p, fmt.Sprintf("installing %d package(s) from baselines", len(names)), false, nil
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
	for _, b := range bs {
		prefix[b.Name] = b.ID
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
	}
	return out, nil
}
