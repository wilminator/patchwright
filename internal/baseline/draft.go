package baseline

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Draft modes: ways to produce the entries of a new baseline or revision
// without typing them. A draft is only a proposal; saving it goes through
// the normal create or add-revision calls.
const (
	DraftCapture = "capture" // what the servers have installed now
	DraftRule    = "rule"    // what a rule resolves to against the servers' last scans
	DraftScreen  = "screen"  // a minimum from the highest versions across hosts and baselines
	DraftImport  = "import"  // entries from CSV or JSON text
)

// Rules for DraftRule.
const (
	RuleLatest   = "latest"   // the newest offered version of every package with an update
	RuleSecurity = "security" // only updates marked as security fixes
	RulePackages = "packages" // the listed packages: "name" (newest offered) or "name=version"
)

// DraftRequest asks for a draft.
type DraftRequest struct {
	Mode      string  `json:"mode"`
	ServerIDs []int64 `json:"server_ids"`
	GroupIDs  []int64 `json:"group_ids"`
	// Names limits capture and screening to package names (globs allowed).
	Names []string `json:"names"`
	// Rule and Packages drive DraftRule.
	Rule     string   `json:"rule"`
	Packages []string `json:"packages"`
	// BaselineIDs are baselines whose newest revision joins a screening.
	BaselineIDs []int64 `json:"baseline_ids"`
	// Format ("csv" or "json") and Data drive DraftImport.
	Format string `json:"format"`
	Data   string `json:"data"`
}

// Shortfall is a host below a proposed floor.
type Shortfall struct {
	ServerID  int64  `json:"server_id"`
	Server    string `json:"server"`
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Floor     string `json:"floor"`
}

// Skipped is something the draft could not turn into an entry.
type Skipped struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Draft is the proposal.
type Draft struct {
	Mode string `json:"mode"`
	// Kind is the kind the entries suit: standard, or minimum for a screening.
	Kind    Kind    `json:"kind"`
	Entries []Entry `json:"entries"`
	// OSFamily is the family of the servers when they all share one.
	OSFamily   string      `json:"os_family"`
	Servers    int         `json:"servers"`
	Shortfalls []Shortfall `json:"shortfalls"`
	Skipped    []Skipped   `json:"skipped"`
}

// targets expands server and group ids into servers, in id order.
func (s *Service) targets(ctx context.Context, serverIDs, groupIDs []int64) ([]model.Server, error) {
	seen := map[int64]bool{}
	var ids []int64
	add := func(id int64) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range serverIDs {
		add(id)
	}
	for _, gid := range groupIDs {
		g, err := s.Servers.GetGroup(ctx, gid)
		if err != nil {
			return nil, err
		}
		for _, id := range g.ServerIDs {
			add(id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]model.Server, 0, len(ids))
	for _, id := range ids {
		srv, err := s.Servers.GetServer(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, nil
}

func commonFamily(srvs []model.Server) string {
	fam := ""
	for _, s := range srvs {
		if s.OSFamily == "" {
			continue
		}
		if fam != "" && fam != s.OSFamily {
			return ""
		}
		fam = s.OSFamily
	}
	return fam
}

func nameWanted(names []string, name string) bool {
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if ok, _ := path.Match(strings.ToLower(strings.TrimSpace(n)), strings.ToLower(name)); ok {
			return true
		}
	}
	return false
}

func key(name, arch string) string { return strings.ToLower(name) + "/" + arch }

func sortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool {
		return es[i].Name < es[j].Name || es[i].Name == es[j].Name && es[i].Arch < es[j].Arch
	})
}

// highestInstalled gathers, per package and architecture, the highest
// installed version across the servers and who has what.
func (s *Service) highestInstalled(ctx context.Context, srvs []model.Server, names []string) (map[string]Entry, map[string]map[int64]string, error) {
	return s.highest(ctx, srvs, names, nil)
}

// highest is highestInstalled with a say on each package: prep may rewrite
// one or leave it out.
func (s *Service) highest(ctx context.Context, srvs []model.Server, names []string, prep func(model.Package) (model.Package, bool)) (map[string]Entry, map[string]map[int64]string, error) {
	best := map[string]Entry{}
	by := map[string]map[int64]string{}
	for _, srv := range srvs {
		pk, err := s.Servers.ListPackages(ctx, srv.ID, "")
		if err != nil {
			return nil, nil, err
		}
		for _, p := range pk {
			if prep != nil {
				var ok bool
				if p, ok = prep(p); !ok {
					continue
				}
			}
			if p.Name == "" || p.Version == "" || !nameWanted(names, p.Name) {
				continue
			}
			k := key(p.Name, p.Arch)
			if by[k] == nil {
				by[k] = map[int64]string{}
			}
			by[k][srv.ID] = p.Version
			if cur, ok := best[k]; !ok || store.CompareVersions(p.Version, cur.Version) > 0 {
				best[k] = Entry{Name: p.Name, Arch: p.Arch, Version: p.Version}
			}
		}
	}
	return best, by, nil
}

// MakeDraft produces the proposal for a request.
func (s *Service) MakeDraft(ctx context.Context, req DraftRequest) (Draft, error) {
	d := Draft{Mode: req.Mode, Kind: KindStandard, Entries: []Entry{}, Shortfalls: []Shortfall{}, Skipped: []Skipped{}}
	if req.Mode == DraftImport {
		es, err := ParseImport(req.Format, req.Data)
		if err != nil {
			return d, err
		}
		d.Entries = es
		return d, nil
	}
	srvs, err := s.targets(ctx, req.ServerIDs, req.GroupIDs)
	if err != nil {
		return d, err
	}
	if len(srvs) == 0 && !(req.Mode == DraftScreen && len(req.BaselineIDs) > 0) {
		return d, errors.New("pick at least one server or group")
	}
	d.Servers, d.OSFamily = len(srvs), commonFamily(srvs)
	switch req.Mode {
	case DraftCapture:
		best, _, err := s.highestInstalled(ctx, srvs, req.Names)
		if err != nil {
			return d, err
		}
		for _, e := range best {
			d.Entries = append(d.Entries, e)
		}
	case DraftRule:
		if err := s.ruleEntries(ctx, srvs, req, &d); err != nil {
			return d, err
		}
	case DraftScreen:
		if err := s.screen(ctx, srvs, req, &d); err != nil {
			return d, err
		}
	default:
		return d, fmt.Errorf("unknown draft mode %q", req.Mode)
	}
	sortEntries(d.Entries)
	if len(d.Entries) == 0 {
		return d, errors.New("nothing to put in a baseline: the servers have no matching packages (scan them first)")
	}
	return d, nil
}

// ruleEntries resolves a rule against each server's last scan and freezes
// the result into exact versions.
func (s *Service) ruleEntries(ctx context.Context, srvs []model.Server, req DraftRequest, d *Draft) error {
	best := map[string]Entry{}
	offer := func(u model.Update) (string, string) {
		name, v := u.Name, u.NewVersion
		if u.KB != "" {
			name = u.KB
			if v == "" {
				v = u.KB
			}
		}
		return name, v
	}
	want := map[string]string{} // lower-case name -> exact version or ""
	if req.Rule == RulePackages {
		if len(req.Packages) == 0 {
			return errors.New("list the packages the rule should resolve")
		}
		for _, p := range req.Packages {
			n, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			if n = strings.TrimSpace(n); n != "" {
				want[strings.ToLower(n)] = strings.TrimSpace(v)
			}
		}
	} else if req.Rule != RuleLatest && req.Rule != RuleSecurity {
		return fmt.Errorf("unknown rule %q (use latest, security or packages)", req.Rule)
	}
	resolved := map[string]bool{}
	for _, srv := range srvs {
		ups, err := s.Servers.ListUpdates(ctx, srv.ID)
		if err != nil {
			return err
		}
		for _, u := range ups {
			name, v := offer(u)
			if name == "" || v == "" || !nameWanted(req.Names, name) {
				continue
			}
			switch req.Rule {
			case RuleSecurity:
				if !u.Security {
					continue
				}
			case RulePackages:
				exact, ok := want[strings.ToLower(name)]
				if !ok || (exact != "" && exact != v) {
					continue
				}
			}
			k := key(name, u.Arch)
			resolved[strings.ToLower(name)] = true
			if cur, ok := best[k]; !ok || store.CompareVersions(v, cur.Version) > 0 {
				best[k] = Entry{Name: name, Arch: u.Arch, Version: v}
			}
		}
	}
	for n, v := range want {
		if !resolved[n] {
			reason := "no server is offered an update for it"
			if v != "" {
				reason = "no server is offered version " + v
			}
			d.Skipped = append(d.Skipped, Skipped{Name: n, Reason: reason})
		}
	}
	sort.Slice(d.Skipped, func(i, j int) bool { return d.Skipped[i].Name < d.Skipped[j].Name })
	for _, e := range best {
		d.Entries = append(d.Entries, e)
	}
	return nil
}

// screen proposes a minimum: the highest version of each package across the
// servers and the newest revisions of the given baselines, plus the hosts
// that fall short of it.
func (s *Service) screen(ctx context.Context, srvs []model.Server, req DraftRequest, d *Draft) error {
	d.Kind = KindMinimum
	best, by, err := s.highestInstalled(ctx, srvs, req.Names)
	if err != nil {
		return err
	}
	for _, id := range req.BaselineIDs {
		b, err := s.Store.GetBaseline(ctx, id)
		if err != nil {
			return err
		}
		if b.Kind == KindDeny {
			d.Skipped = append(d.Skipped, Skipped{Name: b.Name, Reason: "a do-not-install baseline has no versions to raise a floor to"})
			continue
		}
		r, err := s.Store.GetRevision(ctx, id, 0)
		if err != nil {
			return err
		}
		for _, e := range r.Entries {
			if e.Name == ReleaseEntry || !nameWanted(req.Names, e.Name) {
				continue
			}
			k := key(e.Name, e.Arch)
			if cur, ok := best[k]; !ok || store.CompareVersions(e.Version, cur.Version) > 0 {
				best[k] = Entry{Name: e.Name, Arch: e.Arch, Version: e.Version}
			}
		}
	}
	names := map[int64]string{}
	for _, srv := range srvs {
		names[srv.ID] = srv.Name
	}
	for k, e := range best {
		d.Entries = append(d.Entries, e)
		for id, v := range by[k] {
			if store.CompareVersions(v, e.Version) < 0 {
				d.Shortfalls = append(d.Shortfalls, Shortfall{ServerID: id, Server: names[id], Name: e.Name, Installed: v, Floor: e.Version})
			}
		}
	}
	sort.Slice(d.Shortfalls, func(i, j int) bool {
		a, b := d.Shortfalls[i], d.Shortfalls[j]
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.Name < b.Name
	})
	return nil
}

// ParseImport reads entries from CSV (name,version[,arch], optional header)
// or JSON (a list of {name, arch, version}).
func ParseImport(format, data string) ([]Entry, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return nil, errors.New("there is nothing to import")
	}
	var out []Entry
	switch strings.ToLower(format) {
	case "json":
		if err := json.Unmarshal([]byte(data), &out); err != nil {
			var wrap struct {
				Entries []Entry `json:"entries"`
			}
			if json.Unmarshal([]byte(data), &wrap) != nil || len(wrap.Entries) == 0 {
				return nil, fmt.Errorf("the JSON must be a list of {\"name\", \"version\", \"arch\"} objects: %v", err)
			}
			out = wrap.Entries
		}
	case "csv":
		rd := csv.NewReader(bytes.NewBufferString(data))
		rd.FieldsPerRecord = -1
		rd.TrimLeadingSpace = true
		rd.Comment = '#'
		for line := 1; ; line++ {
			rec, err := rd.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("CSV: %v", err)
			}
			if len(rec) < 2 {
				return nil, fmt.Errorf("CSV line %d: expected name,version[,arch]", line)
			}
			if line == 1 && strings.EqualFold(strings.TrimSpace(rec[0]), "name") && strings.EqualFold(strings.TrimSpace(rec[1]), "version") {
				continue
			}
			e := Entry{Name: strings.TrimSpace(rec[0]), Version: strings.TrimSpace(rec[1])}
			if len(rec) > 2 {
				e.Arch = strings.TrimSpace(rec[2])
			}
			out = append(out, e)
		}
	default:
		return nil, fmt.Errorf("unknown import format %q (use csv or json)", format)
	}
	if len(out) == 0 {
		return nil, errors.New("there is nothing to import")
	}
	return out, nil
}

// Published is one revision saved by a successful deployment.
type Published struct {
	BaselineID int64 `json:"baseline_id"`
	Rev        int   `json:"rev"`
	Approved   bool  `json:"approved"`
}

// PublishFromDeployment saves what a successful deployment installed as the
// next revision of every standard baseline whose source group the
// deployment targeted. A baseline that requires approval keeps the revision
// waiting; otherwise it is used at once and staged. A deployment that
// installed nothing publishes nothing.
func (s *Service) PublishFromDeployment(ctx context.Context, deploymentID int64, groupIDs []int64, installed []model.Update) ([]Published, error) {
	if len(groupIDs) == 0 {
		return nil, nil
	}
	bs, err := s.Store.SourcedFromGroups(ctx, groupIDs)
	if err != nil || len(bs) == 0 {
		return nil, err
	}
	entries := EntriesFromUpdates(installed)
	if len(entries) == 0 {
		return nil, nil
	}
	var out []Published
	for _, b := range bs {
		note := fmt.Sprintf("published by deployment %d", deploymentID)
		rev, err := s.Store.AddRevisionApproval(ctx, b.ID, entries, note, "deployment", &deploymentID, !b.RequireApproval)
		if err != nil {
			return out, err
		}
		out = append(out, Published{BaselineID: b.ID, Rev: rev.Rev, Approved: rev.Approved})
		if rev.Approved && s.Enqueue != nil {
			if _, err := s.Stage(ctx, b.ID, nil, "baseline:auto-publish"); err != nil {
				// Staging problems never undo the publication.
				continue
			}
		}
	}
	return out, nil
}
