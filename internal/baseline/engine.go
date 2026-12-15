package baseline

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

// Action is what the preflight decided for one entry.
type Action string

const (
	// ActionInstall: the version the baseline names is the one on offer.
	ActionInstall Action = "install"
	// ActionOK: already at the baseline version.
	ActionOK Action = "ok"
	// ActionHeld: a hold keeps it where it is ("behind baseline").
	ActionHeld Action = "held"
	// ActionNewer: installed version is newer than the baseline; plans
	// never downgrade, so it is left alone.
	ActionNewer Action = "newer"
	// ActionDenied: a version on a do-not-install list is installed.
	ActionDenied Action = "denied"
	// ActionBlocked: the exact version cannot be installed (not offered by
	// the server's repositories, not installed, or two baselines disagree).
	// A blocked entry fails the server before anything changes.
	ActionBlocked Action = "blocked"
)

// Decision is the preflight result for one baseline entry.
type Decision struct {
	Name      string `json:"name"`
	Arch      string `json:"arch,omitempty"`
	Want      string `json:"want"`
	Installed string `json:"installed,omitempty"`
	Offered   string `json:"offered,omitempty"`
	Baseline  string `json:"baseline"` // "web-prod rev 7"
	Action    Action `json:"action"`
	// From says where an "install" comes from: "repo" or "cache".
	From   string             `json:"from,omitempty"`
	File   *model.InstallFile `json:"file,omitempty"`
	Reason string             `json:"reason,omitempty"`
	// Notice is something to look at even when the action is fine (a denied
	// version is installed, a minimum lifted a hold). Alert marks decisions
	// that belong in an alert list.
	Notice string `json:"notice,omitempty"`
	Alert  bool   `json:"alert,omitempty"`
	// Cause names the baseline revision behind an alert when it is not the
	// one in Baseline (a deny list or a minimum acting on a standard entry).
	Cause string `json:"cause,omitempty"`
}

// Source is one revision of a baseline that applies to a server.
type Source struct {
	BaselineID int64   `json:"baseline_id"`
	Name       string  `json:"name"`
	Rev        int     `json:"rev"`
	Kind       Kind    `json:"kind"`
	Entries    []Entry `json:"-"`
	CacheMode  string  `json:"-"` // "repo_first" or "cache_only"
	// NativeEnforce: a do-not-install baseline that is also set in the
	// host's package manager.
	NativeEnforce bool `json:"-"`
	// Release is the release pin of the revision ("" when it has none); the
	// pin is taken out of Entries so package evaluation never sees it.
	Release string `json:"release,omitempty"`
	// Cached lists the patch cache files of this revision.
	Cached []CacheFile `json:"-"`
	// Foreign: the revision has entries, none of them for this server's release.
	Foreign bool `json:"-"`
}

func (s Source) label() string { return fmt.Sprintf("%s rev %d", s.Name, s.Rev) }

type denyRule struct {
	Entry
	src Source
}

func denyRules(sources []Source) []denyRule {
	var out []denyRule
	for _, s := range sources {
		if s.Kind != KindDeny {
			continue
		}
		for _, e := range s.Entries {
			out = append(out, denyRule{e, s})
		}
	}
	return out
}

// deniedBy returns the rule that forbids version v of a package, if any.
func deniedBy(rules []denyRule, name, arch, v string) *denyRule {
	for i := range rules {
		r := &rules[i]
		if nameMatch(r.Name, name, "") && (r.Arch == "" || arch == "" || r.Arch == arch) && MatchVersion(r.Version, v) {
			return r
		}
	}
	return nil
}

type target struct {
	name, arch string
	exact      string
	exactSrc   Source
	floor      string
	floorSrc   Source
	conflict   string
	// optional: only tracking baselines name the version, so a server
	// without the package is left alone.
	optional bool
}

// Evaluate compares a server's baselines with what it has and what its
// repositories offer. Precedence: do-not-install beats minimum, minimum
// beats a hold, a hold beats a standard baseline. It is a pure function of
// the last scan.
func Evaluate(sources []Source, installed []model.Package, updates []model.Update, holds []Hold) []Decision {
	denies := denyRules(sources)
	targets := map[string]*target{}
	var order []string
	get := func(e Entry) *target {
		k := strings.ToLower(e.Name) + "/" + e.Arch
		t, ok := targets[k]
		if !ok {
			t = &target{name: e.Name, arch: e.Arch}
			targets[k] = t
			order = append(order, k)
		}
		return t
	}
	for _, s := range sources {
		for _, e := range s.Entries {
			switch s.Kind {
			case KindStandard, KindTracking:
				t := get(e)
				if t.exact == "" {
					t.optional = s.Kind == KindTracking
				} else if s.Kind == KindStandard {
					t.optional = false
				}
				if t.exact != "" && t.exact != e.Version {
					t.conflict = fmt.Sprintf("%s wants %s but %s wants %s", t.exactSrc.label(), t.exact, s.label(), e.Version)
				} else if t.exact == "" {
					t.exact, t.exactSrc = e.Version, s
				}
			case KindMinimum:
				t := get(e)
				// The highest floor wins when several baselines set one.
				if t.floor == "" || store.CompareVersions(e.Version, t.floor) > 0 {
					t.floor, t.floorSrc = e.Version, s
				}
			}
		}
	}

	var out []Decision
	covered := map[string]bool{}
	byName := indexPackages(installed)
	for _, k := range order {
		t := targets[k]
		have := byName[strings.ToLower(t.name)]
		if t.optional && t.floor == "" && absent(Entry{Name: t.name, Arch: t.arch, Version: t.exact}, have, updates) {
			continue
		}
		covered[strings.ToLower(t.name)] = true
		out = append(out, evaluateOne(t, denies, have, updates, holds))
	}
	// Denied versions that no other entry mentions: alert when installed.
	seen := map[string]bool{}
	for _, r := range denies {
		for _, p := range installed {
			if covered[strings.ToLower(p.Name)] || seen[strings.ToLower(p.Name)+"/"+p.Arch] {
				continue
			}
			if hit := deniedBy([]denyRule{r}, p.Name, p.Arch, p.Version); hit != nil {
				seen[strings.ToLower(p.Name)+"/"+p.Arch] = true
				out = append(out, Decision{Name: p.Name, Arch: p.Arch, Want: "not " + r.Version, Installed: p.Version,
					Baseline: r.src.label(), Action: ActionDenied, Alert: true,
					Reason: "this version is on the do-not-install list"})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// indexPackages groups packages by lower-case name, so that evaluating a
// full package level does not scan the whole inventory for every entry.
func indexPackages(ps []model.Package) map[string][]model.Package {
	out := make(map[string][]model.Package, len(ps))
	for _, p := range ps {
		k := strings.ToLower(p.Name)
		out[k] = append(out[k], p)
	}
	return out
}

// absent reports whether a tracked entry does not concern a server: the
// package is not installed and that version is not offered to it either (a
// Windows update that is still to be installed is offered, not installed).
func absent(e Entry, installed []model.Package, updates []model.Update) bool {
	if _, ok := findInstalled(installed, e); ok {
		return false
	}
	up, ok := findUpdate(updates, e)
	return !ok || up.NewVersion != e.Version
}

func evaluateOne(t *target, denies []denyRule, installed []model.Package, updates []model.Update, holds []Hold) Decision {
	e := Entry{Name: t.name, Arch: t.arch}
	d := Decision{Name: t.name, Arch: t.arch}
	switch {
	case t.exact != "":
		d.Want, d.Baseline = t.exact, t.exactSrc.label()
	default:
		d.Want, d.Baseline = ">= "+t.floor, t.floorSrc.label()
	}
	inst, haveInst := findInstalled(installed, e)
	up, haveUp := findUpdate(updates, e)
	if haveInst {
		d.Installed = inst.Version
	}
	if haveUp {
		d.Offered = up.NewVersion
	}
	denied := func(v string) *denyRule { return deniedBy(denies, t.name, t.arch, v) }
	if t.exact == "" {
		d.Cause = t.floorSrc.label()
	}
	if haveInst {
		if r := denied(inst.Version); r != nil {
			d.Notice, d.Alert, d.Cause = "installed version is on the do-not-install list ("+r.src.label()+")", true, r.src.label()
		}
	}
	block := func(reason string, alert bool) Decision {
		d.Action, d.Reason, d.Alert = ActionBlocked, reason, d.Alert || alert
		return d
	}
	if t.conflict != "" {
		return block("baselines disagree: "+t.conflict, false)
	}
	if t.exact != "" && t.floor != "" && store.CompareVersions(t.exact, t.floor) < 0 {
		d.Cause = t.floorSrc.label()
		return block(fmt.Sprintf("%s wants %s, below the minimum %s of %s", t.exactSrc.label(), t.exact, t.floor, t.floorSrc.label()), true)
	}
	if t.exact != "" {
		if r := denied(t.exact); r != nil {
			d.Cause = r.src.label()
			return block("the version is on the do-not-install list ("+r.src.label()+")", true)
		}
	}

	// What would satisfy the rules, and is the server already there?
	floorUnmet := t.floor != "" && (!haveInst || store.CompareVersions(inst.Version, t.floor) < 0)
	want := t.exact
	switch {
	case want != "":
		if haveInst && inst.Version == want {
			d.Action = ActionOK
			return d
		}
	default:
		if haveInst && !floorUnmet && denied(inst.Version) == nil {
			d.Action = ActionOK
			return d
		}
		switch {
		case haveUp && store.CompareVersions(up.NewVersion, t.floor) >= 0 && denied(up.NewVersion) == nil:
			want = up.NewVersion
		case haveUp && denied(up.NewVersion) != nil:
			return block(fmt.Sprintf("the repositories offer %s, which is on the do-not-install list; the minimum is %s", up.NewVersion, t.floor), true)
		case haveUp:
			return block(fmt.Sprintf("the repositories offer %s, below the minimum %s", up.NewVersion, t.floor), true)
		case haveInst:
			return block(fmt.Sprintf("%s is installed, below the minimum %s, and no update is offered", inst.Version, t.floor), true)
		default:
			return block(fmt.Sprintf("not installed and no update is offered (the minimum is %s)", t.floor), true)
		}
	}

	// A follower ahead of the sources is only reported, held or not.
	if t.optional && !floorUnmet && haveInst && store.CompareVersions(inst.Version, want) > 0 {
		d.Action, d.Reason = ActionNewer, "installed version is newer; plans do not downgrade"
		return d
	}

	if h := heldBy(holds, t.name, d.Installed, d.Offered); h != nil {
		if floorUnmet {
			d.Notice, d.Alert, d.Cause = "the minimum lifted a hold"+holdWhy(h), true, t.floorSrc.label()
			d.Action = ActionInstall
			return d
		}
		d.Action, d.Reason = ActionHeld, "behind the baseline"+holdWhy(h)
		return d
	}
	var cached *CacheFile
	cacheOnly := false
	if t.exact != "" {
		cacheOnly = t.exactSrc.CacheMode == "cache_only"
		cached = cacheLookup(t.exactSrc, t.name, t.arch, want)
	}
	fromCache := func() Decision {
		d.Action, d.From = ActionInstall, "cache"
		d.File = &model.InstallFile{SHA256: cached.SHA256, Name: cached.Name, Package: cached.Package, Version: cached.Version, Arch: cached.Arch}
		return d
	}
	switch {
	case haveInst && store.CompareVersions(inst.Version, want) > 0:
		d.Action, d.Reason = ActionNewer, "installed version is newer; plans do not downgrade"
	case cacheOnly && cached != nil:
		return fromCache()
	case cacheOnly:
		return block("this baseline installs only from the patch cache, which has no file for "+want, false)
	case haveUp && up.NewVersion == want:
		d.Action, d.From = ActionInstall, "repo"
	case cached != nil:
		return fromCache()
	case haveUp:
		return block(fmt.Sprintf("the repositories offer %s, not %s, and the patch cache has no copy of %s", up.NewVersion, want, want), false)
	case haveInst:
		return block(fmt.Sprintf("%s is installed and no update to %s is offered or cached", inst.Version, want), false)
	default:
		return block("not installed and no update is offered (baselines only update installed packages)", false)
	}
	return d
}

// cacheLookup finds the patch cache file of a revision for name/arch/version.
func cacheLookup(src Source, name, arch, version string) *CacheFile {
	for i := range src.Cached {
		f := &src.Cached[i]
		if strings.EqualFold(f.Package, name) && f.Version == osdriver.NormalizeVersion(version) && (arch == "" || f.Arch == arch) {
			return f
		}
	}
	return nil
}

func holdWhy(h *Hold) string {
	if h.Reason != "" {
		return ": " + h.Reason
	}
	return ""
}

func nameMatch(entry, name, kb string) bool {
	return strings.EqualFold(entry, name) || (kb != "" && strings.EqualFold(entry, kb))
}

func findInstalled(ps []model.Package, e Entry) (model.Package, bool) {
	var best model.Package
	found := false
	for _, p := range ps {
		if !nameMatch(e.Name, p.Name, "") || (e.Arch != "" && p.Arch != e.Arch) {
			continue
		}
		// An installed Windows hotfix has no version: its KB stands for it.
		if p.Source == "hotfix" && p.Version == "" {
			p.Version = p.Name
		}
		if !found || store.CompareVersions(p.Version, best.Version) > 0 {
			best, found = p, true
		}
	}
	return best, found
}

func findUpdate(us []model.Update, e Entry) (model.Update, bool) {
	for _, u := range us {
		if nameMatch(e.Name, u.Name, u.KB) && (e.Arch == "" || u.Arch == e.Arch) {
			// An offered Windows update has no version either.
			if u.NewVersion == "" {
				u.NewVersion = u.KB
			}
			return u, true
		}
	}
	return model.Update{}, false
}

func heldBy(holds []Hold, name string, versions ...string) *Hold {
	for i := range holds {
		h := &holds[i]
		if h.VersionGlob == "" && h.Matches(name, "") {
			return h
		}
		for _, v := range versions {
			if v != "" && h.Matches(name, v) {
				return h
			}
		}
	}
	return nil
}

// Blocked returns the decisions that stop a server from being patched.
func Blocked(ds []Decision) []Decision {
	var out []Decision
	for _, d := range ds {
		if d.Action == ActionBlocked {
			out = append(out, d)
		}
	}
	return out
}

// installNames turns the "install" decisions into the Packages list an
// install job takes.
func installNames(ds []Decision, updates []model.Update) []string {
	var out []string
	for _, d := range ds {
		if d.Action != ActionInstall || d.From == "cache" {
			continue
		}
		name := d.Name
		if u, ok := findUpdate(updates, Entry{Name: d.Name, Arch: d.Arch}); ok && u.KB != "" {
			name = u.KB
		}
		if d.Arch != "" {
			name += "." + d.Arch
		}
		out = append(out, name)
	}
	return out
}

// ApplyHolds returns the install parameters with held packages and
// do-not-install versions taken out. With no explicit package list,
// "everything available" becomes the list of available updates minus those.
// The second result lists what was left out. Parameters are returned
// unchanged when nothing matters.
func ApplyHolds(p model.InstallParams, updates []model.Update, holds []Hold, denies []denyRule) (model.InstallParams, []string) {
	if len(holds) == 0 && len(denies) == 0 {
		return p, nil
	}
	skip := func(u model.Update) bool {
		return heldBy(holds, u.Name, u.CurrentVersion, u.NewVersion) != nil ||
			(u.KB != "" && heldBy(holds, u.KB) != nil) ||
			deniedBy(denies, u.Name, u.Arch, u.NewVersion) != nil ||
			(u.KB != "" && deniedBy(denies, u.KB, u.Arch, u.NewVersion) != nil)
	}
	var kept, skipped []string
	if len(p.Packages) > 0 {
		for _, n := range p.Packages {
			base := strings.SplitN(n, ".", 2)[0]
			drop := false
			matched := false
			for _, u := range updates {
				if nameMatch(n, u.Name, u.KB) || nameMatch(base, u.Name, u.KB) {
					matched = true
					if skip(u) {
						drop = true
					}
				}
			}
			if !matched {
				drop = heldBy(holds, n) != nil || heldBy(holds, base) != nil
			}
			if drop {
				skipped = append(skipped, n)
			} else {
				kept = append(kept, n)
			}
		}
	} else {
		for _, u := range updates {
			if p.SecurityOnly && !u.Security {
				continue
			}
			if skip(u) {
				skipped = append(skipped, u.Name)
				continue
			}
			n := u.Name
			if u.KB != "" {
				n = u.KB
			}
			kept = append(kept, n)
		}
	}
	if len(skipped) == 0 {
		return p, nil
	}
	p.Packages = kept
	return p, skipped
}
