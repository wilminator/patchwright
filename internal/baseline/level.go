package baseline

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func lower(s string) string { return strings.ToLower(s) }

// How a follower compares with a baseline's newest approved revision.
const (
	LevelCurrent       = "current"        // every version matches
	LevelAhead         = "ahead"          // nothing older, something newer
	LevelBehind        = "behind"         // something older (or, standard baselines, missing)
	LevelUnscanned     = "unscanned"      // no inventory yet
	LevelNotApplicable = "not_applicable" // outside the OS scope, or no versions for its release
)

// ServerLevel is one follower's state.
type ServerLevel struct {
	ServerID int64  `json:"server_id"`
	State    string `json:"state"`
	Pinned   bool   `json:"pinned"` // the assignment pins another revision
	Behind   int    `json:"behind"`
	Ahead    int    `json:"ahead"`
}

// Level is "Current of Total followers are at revision Rev".
type Level struct {
	BaselineID int64         `json:"baseline_id"`
	Rev        int           `json:"rev"`
	Current    int           `json:"current"`
	Ahead      int           `json:"ahead"`
	Behind     int           `json:"behind"`
	Total      int           `json:"total"` // without not_applicable
	Servers    []ServerLevel `json:"servers"`
}

// compareLevel counts the entries a server is behind and ahead on. With
// tracked set, a package the server neither has nor is offered is ignored.
func compareLevel(entries []Entry, installed []model.Package, updates []model.Update, tracked bool) (behind, ahead int) {
	byName := indexPackages(installed)
	for _, e := range entries {
		if e.Name == ReleaseEntry {
			continue
		}
		have := byName[lower(e.Name)]
		if tracked && absent(e, have, updates) {
			continue
		}
		inst, ok := findInstalled(have, e)
		switch {
		case !ok:
			behind++
		case inst.Version == e.Version:
		case store.CompareVersions(inst.Version, e.Version) > 0:
			ahead++
		case store.CompareVersions(inst.Version, e.Version) < 0:
			behind++
		}
	}
	return behind, ahead
}

func (l *Level) add(s ServerLevel) {
	l.Servers = append(l.Servers, s)
	switch s.State {
	case LevelNotApplicable:
		return
	case LevelCurrent:
		l.Current++
	case LevelAhead:
		l.Ahead++
	case LevelBehind:
		l.Behind++
	}
	l.Total++
}

// Level compares every server assigned a baseline with its newest approved
// revision, from the last scans.
func (s *Service) Level(ctx context.Context, b Baseline) (Level, error) {
	l := Level{BaselineID: b.ID, Servers: []ServerLevel{}}
	rev, err := s.Store.GetRevision(ctx, b.ID, 0)
	if errors.Is(err, store.ErrNotFound) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	l.Rev = rev.Rev
	asg, err := s.Store.ListAssignments(ctx, b.ID)
	if err != nil {
		return l, err
	}
	// A server's own assignment wins over its group's, as in resolve.
	sort.SliceStable(asg, func(i, j int) bool { return asg[i].ServerID != nil && asg[j].ServerID == nil })
	pinned := map[int64]bool{}
	var ids []int64
	add := func(id int64, pin bool) {
		if _, ok := pinned[id]; !ok {
			pinned[id] = pin
			ids = append(ids, id)
		}
	}
	for _, a := range asg {
		pin := a.PinnedRev != nil && *a.PinnedRev != rev.Rev
		if a.ServerID != nil {
			add(*a.ServerID, pin)
		} else if a.GroupID != nil {
			if g, err := s.Servers.GetGroup(ctx, *a.GroupID); err == nil {
				for _, id := range g.ServerIDs {
					add(id, pin)
				}
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		srv, err := s.Servers.GetServer(ctx, id)
		if err != nil {
			continue
		}
		sl := ServerLevel{ServerID: id, Pinned: pinned[id]}
		entries := EntriesFor(rev.Entries, srv)
		pk, err := s.Servers.ListPackages(ctx, id, "")
		if err != nil {
			return l, err
		}
		switch {
		case !b.AppliesTo(srv) || len(entries) == 0:
			sl.State = LevelNotApplicable
		case len(pk) == 0:
			sl.State = LevelUnscanned
		default:
			ups, err := s.Servers.ListUpdates(ctx, id)
			if err != nil {
				return l, err
			}
			sl.Behind, sl.Ahead = compareLevel(entries, pk, ups, b.Kind == KindTracking)
			switch {
			case sl.Behind > 0:
				sl.State = LevelBehind
			case sl.Ahead > 0:
				sl.State = LevelAhead
			default:
				sl.State = LevelCurrent
			}
		}
		l.add(sl)
	}
	return l, nil
}

// Levels returns the level of every assigned standard and tracking baseline.
func (s *Service) Levels(ctx context.Context) ([]Level, error) {
	bs, err := s.Store.ListBaselines(ctx)
	if err != nil {
		return nil, err
	}
	out := []Level{}
	for _, b := range bs {
		if !b.Kind.Exact() || b.Assigned == 0 {
			continue
		}
		l, err := s.Level(ctx, b)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}
