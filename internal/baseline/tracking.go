package baseline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

// A tracking baseline's source servers are chosen when it is created and can
// only shrink afterwards. Its revisions are the full package level of those
// servers, taken at creation and after every successful deployment that
// patched one of them.

var (
	// errNoLevel: the chosen sources give nothing to capture.
	errNoLevel = errors.New("nothing to track: pick source servers that have been scanned")
	// errTrackingEdit: nobody writes a tracking baseline's versions.
	errTrackingEdit = errors.New("a tracking baseline's versions come from its source servers and cannot be edited")
)

// trackable keeps what a plan can install: Windows software from the
// registry is left out, and an installed Windows update stands for itself.
func trackable(p model.Package) (model.Package, bool) {
	switch p.Source {
	case "registry":
		return p, false
	case "hotfix":
		if p.Version == "" {
			p.Version = p.Name
		}
	}
	return p, true
}

// level is the full package level of the servers: per release, the highest
// installed version of every package.
func (s *Service) level(ctx context.Context, b Baseline, srvs []model.Server) ([]Entry, error) {
	byOS := map[string][]model.Server{}
	for _, srv := range srvs {
		if tag := OSTag(srv); tag != "" && b.AppliesTo(srv) {
			byOS[tag] = append(byOS[tag], srv)
		}
	}
	out := []Entry{}
	for tag, group := range byOS {
		best, _, err := s.highest(ctx, group, nil, trackable)
		if err != nil {
			return nil, err
		}
		for _, e := range best {
			e.OS = tag
			out = append(out, e)
		}
	}
	sortLevel(out)
	return out, nil
}

func sortLevel(es []Entry) {
	sort.Slice(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.OS < b.OS
	})
}

// sameEntries compares two revisions regardless of order.
func sameEntries(a, b []Entry) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	sortLevel(x)
	sortLevel(y)
	return slices.Equal(x, y)
}

// CreateTracking creates a tracking baseline whose revision 1 is what the
// chosen servers have now. Groups are expanded to their members once.
func (s *Service) CreateTracking(ctx context.Context, b Baseline, serverIDs, groupIDs []int64, by string) (Baseline, error) {
	srvs, err := s.targets(ctx, serverIDs, groupIDs)
	if err != nil {
		return Baseline{}, err
	}
	if b.OSFamily == "" {
		b.OSFamily = commonFamily(srvs)
	}
	entries, err := s.level(ctx, b, srvs)
	if err != nil {
		return Baseline{}, err
	}
	if len(entries) == 0 {
		return Baseline{}, errNoLevel
	}
	b.Kind = KindTracking
	b.SourceIDs = nil
	for _, srv := range srvs {
		b.SourceIDs = append(b.SourceIDs, srv.ID)
	}
	out, err := s.Store.CreateBaseline(ctx, b, entries, by)
	if err != nil || !b.RequireApproval {
		return out, err
	}
	// The creator's own capture is in use; the switch is for later ones.
	return s.Store.SetPublishing(ctx, out.ID, nil, true)
}

// PublishTracking saves the current level of the sources as the next revision
// of every tracking baseline that has one of the patched servers as a source.
// A level equal to the newest revision publishes nothing. It reads the
// inventory, which the install and reboot jobs re-scan. installed holds, per
// patched server, what the deployment installed on it.
func (s *Service) PublishTracking(ctx context.Context, deploymentID int64, installed map[int64][]model.Update) ([]Published, error) {
	if len(installed) == 0 {
		return nil, nil
	}
	patched := make([]int64, 0, len(installed))
	for id := range installed {
		patched = append(patched, id)
	}
	bs, err := s.Store.TrackingSources(ctx, patched)
	if err != nil {
		return nil, err
	}
	var out []Published
	var errs []error
	for _, b := range bs {
		p, err := s.publishLevel(ctx, b, deploymentID, installed)
		if p != nil {
			out = append(out, *p)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("baseline %s: %w", b.Name, err))
		}
	}
	return out, errors.Join(errs...)
}

// isDefinitionUpdate: Defender's malware definitions come out several times a
// day under one KB number, are never listed as an installed hotfix, and are not
// something a patch run can bring a follower to. In a level they would leave
// every follower "behind" for good.
func isDefinitionUpdate(kb, title string) bool {
	switch strings.ToUpper(kb) {
	case "KB2267602", "KB915597", "KB2310138", "KB2461484":
		return true
	}
	t := strings.ToLower(title)
	return strings.Contains(t, "security intelligence update") || strings.Contains(t, "definition update")
}

// windowsUpdates adds the Windows updates the scan cannot show: not every
// update is listed as an installed hotfix. Those a source was seen to
// install stay in the level from then on.
func windowsUpdates(level, last []Entry, srvs []model.Server, installed map[int64][]model.Update) []Entry {
	have := map[Entry]bool{}
	for _, e := range level {
		have[e] = true
	}
	tags := map[string]bool{}
	add := func(e Entry) {
		if !have[e] {
			have[e] = true
			level = append(level, e)
		}
	}
	for _, srv := range srvs {
		if srv.OSFamily != "windows" || OSTag(srv) == "" {
			continue
		}
		tags[OSTag(srv)] = true
		var kbs []model.Update
		for _, u := range installed[srv.ID] {
			if u.KB != "" && !isDefinitionUpdate(u.KB, u.Title) {
				kbs = append(kbs, u)
			}
		}
		for _, e := range EntriesFromUpdates(kbs) {
			e.Arch, e.OS = "", OSTag(srv)
			add(e)
		}
	}
	for _, e := range last {
		if tags[e.OS] && e.Arch == "" && strings.HasPrefix(e.Name, "KB") && !isDefinitionUpdate(e.Name, "") {
			add(e)
		}
	}
	sortLevel(level)
	return level
}

func (s *Service) publishLevel(ctx context.Context, b Baseline, deploymentID int64, installed map[int64][]model.Update) (*Published, error) {
	ids, err := s.Store.ListSources(ctx, b.ID)
	if err != nil {
		return nil, err
	}
	srvs, err := s.targets(ctx, ids, nil)
	if err != nil {
		return nil, err
	}
	entries, err := s.level(ctx, b, srvs)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	last, err := s.Store.LastRevision(ctx, b.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	entries = windowsUpdates(entries, last.Entries, srvs, installed)
	if sameEntries(last.Entries, entries) {
		return nil, nil
	}
	note := fmt.Sprintf("source level after deployment %d", deploymentID)
	rev, err := s.Store.AddRevisionApproval(ctx, b.ID, entries, note, "deployment", &deploymentID, !b.RequireApproval)
	if err != nil {
		return nil, err
	}
	p := &Published{BaselineID: b.ID, Rev: rev.Rev, Approved: rev.Approved}
	if err := s.Store.CarryCacheRefs(ctx, b.ID, rev.Rev, entries); err != nil {
		return p, err
	}
	if rev.Approved && s.Enqueue != nil {
		// Staging problems never undo the publication.
		_, _ = s.Stage(ctx, b.ID, nil, "baseline:auto-publish")
	}
	return p, nil
}

// namedFiles returns the cached files whose package version the entries name.
func namedFiles(files []CacheFile, entries []Entry) []CacheFile {
	src := Source{Cached: files}
	seen := map[string]bool{}
	var out []CacheFile
	for _, e := range entries {
		if f := cacheLookup(src, e.Name, e.Arch, e.Version); f != nil && !seen[f.SHA256] {
			seen[f.SHA256] = true
			out = append(out, *f)
		}
	}
	return out
}

// trackedStageItems is what a follower of a tracking baseline has to
// download: versions it is behind on, and ones it is offered and lacks.
func trackedStageItems(entries []Entry, installed []model.Package, updates []model.Update, holds []Hold) []osdriver.StageItem {
	byName := indexPackages(installed)
	var out []osdriver.StageItem
	for _, e := range entries {
		if e.Name == ReleaseEntry {
			continue
		}
		have := byName[lower(e.Name)]
		if absent(e, have, updates) {
			continue
		}
		inst, ok := findInstalled(have, e)
		if ok && store.CompareVersions(inst.Version, e.Version) >= 0 {
			continue
		}
		up, _ := findUpdate(updates, e)
		if heldBy(holds, e.Name, inst.Version, up.NewVersion) != nil {
			continue
		}
		out = append(out, osdriver.StageItem{Name: e.Name, Arch: e.Arch, Version: e.Version})
	}
	return out
}
