package baseline

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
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
	Reason    string `json:"reason,omitempty"`
}

// Source is one revision of a baseline that applies to a server.
type Source struct {
	BaselineID int64   `json:"baseline_id"`
	Name       string  `json:"name"`
	Rev        int     `json:"rev"`
	Kind       Kind    `json:"kind"`
	Entries    []Entry `json:"-"`
}

func (s Source) label() string { return fmt.Sprintf("%s rev %d", s.Name, s.Rev) }

// Evaluate compares the standard baselines with what a server has and what
// its repositories offer. It is a pure function of the last scan.
func Evaluate(sources []Source, installed []model.Package, updates []model.Update, holds []Hold) []Decision {
	// Two baselines naming different versions of one package cannot both hold.
	type want struct {
		version string
		src     Source
	}
	first := map[string]want{}
	conflicts := map[string]string{}
	for _, s := range sources {
		if s.Kind != KindStandard {
			continue
		}
		for _, e := range s.Entries {
			k := strings.ToLower(e.Name) + "/" + e.Arch
			if w, ok := first[k]; ok && w.version != e.Version {
				conflicts[k] = fmt.Sprintf("%s wants %s but %s wants %s", w.src.label(), w.version, s.label(), e.Version)
			} else if !ok {
				first[k] = want{e.Version, s}
			}
		}
	}

	var out []Decision
	done := map[string]bool{}
	for _, s := range sources {
		if s.Kind != KindStandard {
			continue
		}
		for _, e := range s.Entries {
			k := strings.ToLower(e.Name) + "/" + e.Arch
			if done[k] {
				continue
			}
			done[k] = true
			d := Decision{Name: e.Name, Arch: e.Arch, Want: e.Version, Baseline: s.label()}
			if msg, bad := conflicts[k]; bad {
				d.Action, d.Reason = ActionBlocked, "baselines disagree: "+msg
				out = append(out, d)
				continue
			}
			inst, haveInst := findInstalled(installed, e)
			up, haveUp := findUpdate(updates, e)
			if haveInst {
				d.Installed = inst.Version
			}
			if haveUp {
				d.Offered = up.NewVersion
			}
			switch {
			case haveInst && inst.Version == e.Version:
				d.Action = ActionOK
			case heldBy(holds, e.Name, d.Installed, d.Offered) != nil:
				h := heldBy(holds, e.Name, d.Installed, d.Offered)
				d.Action, d.Reason = ActionHeld, "behind the baseline"+holdWhy(h)
			case haveUp && up.NewVersion == e.Version:
				d.Action = ActionInstall
			case haveInst && store.CompareVersions(inst.Version, e.Version) > 0:
				d.Action, d.Reason = ActionNewer, "installed version is newer; plans do not downgrade"
			case haveUp:
				d.Action, d.Reason = ActionBlocked, fmt.Sprintf("the repositories offer %s, not %s", up.NewVersion, e.Version)
			case haveInst:
				d.Action, d.Reason = ActionBlocked, fmt.Sprintf("%s is installed and no update to %s is offered", inst.Version, e.Version)
			default:
				d.Action, d.Reason = ActionBlocked, "not installed and no update is offered (baselines only update installed packages)"
			}
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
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
		if !found || store.CompareVersions(p.Version, best.Version) > 0 {
			best, found = p, true
		}
	}
	return best, found
}

func findUpdate(us []model.Update, e Entry) (model.Update, bool) {
	for _, u := range us {
		if nameMatch(e.Name, u.Name, u.KB) && (e.Arch == "" || u.Arch == e.Arch) {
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
		if d.Action != ActionInstall {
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

// ApplyHolds returns the install parameters with held packages taken out.
// With no explicit package list, "everything available" becomes the list of
// available updates minus the held ones. The second result lists what was
// left out. Parameters are returned unchanged when no hold matters.
func ApplyHolds(p model.InstallParams, updates []model.Update, holds []Hold) (model.InstallParams, []string) {
	if len(holds) == 0 {
		return p, nil
	}
	var kept, skipped []string
	if len(p.Packages) > 0 {
		for _, n := range p.Packages {
			base := strings.SplitN(n, ".", 2)[0]
			var vs []string
			for _, u := range updates {
				if nameMatch(n, u.Name, u.KB) || nameMatch(base, u.Name, u.KB) {
					vs = append(vs, u.CurrentVersion, u.NewVersion)
				}
			}
			if heldBy(holds, n, vs...) != nil || heldBy(holds, base, vs...) != nil {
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
			if heldBy(holds, u.Name, u.CurrentVersion, u.NewVersion) != nil ||
				(u.KB != "" && heldBy(holds, u.KB) != nil) {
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
