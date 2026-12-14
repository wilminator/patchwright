// Package baseline implements version baselines: named lists of version
// rules with immutable numbered revisions, assigned to groups and servers,
// plus holds. A deployment plan that applies baselines resolves each
// server's rules, checks them against the server's last scan, and installs
// exactly the versions named (docs/design/version-baselines.md).
package baseline

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Kind says how a baseline's entries are used.
type Kind string

const (
	KindStandard Kind = "standard" // exact versions to install
	KindMinimum  Kind = "minimum"  // floors: never below
	KindDeny     Kind = "deny"     // versions that must never be installed
	// KindTracking: exact versions captured from source servers chosen at
	// creation and published again after deployments that patch them. Nobody
	// edits its versions.
	KindTracking Kind = "tracking"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return k.Exact() || k == KindMinimum || k == KindDeny }

// Exact reports whether the entries are exact versions to install: a
// standard or a tracking baseline. Both are preflighted, staged and cached.
func (k Kind) Exact() bool { return k == KindStandard || k == KindTracking }

// ReleaseEntry is the reserved entry name of a release pin: a standard
// baseline line "@release 2023.6.20241010" holds servers on that Amazon
// Linux 2023 release rather than on a package.
const ReleaseEntry = "@release"

var releaseVer = regexp.MustCompile(`^\d{4}\.\d+\.\d{8}(\.\d+)?$`)

// Entry is one rule of a revision. Name is a package name (Linux) or a KB
// number such as KB5034441 (Windows). Arch "" matches any architecture.
// Version is exact for standard baselines.
type Entry struct {
	Name    string `json:"name"`
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version"`
	// OS limits the entry to servers of one release (OSTag, for example
	// "ubuntu-24.04"): a tracking baseline records where it captured each
	// version. Empty means any release.
	OS string `json:"os,omitempty"`
}

// OSTag names a server's release as far as package versions depend on it:
// id and major version, or the whole version where minor releases differ.
// "" while the OS is not known.
func OSTag(srv model.Server) string {
	id := strings.ToLower(srv.OSID)
	if id == "" {
		return ""
	}
	v := srv.OSVersion
	switch id {
	case "ubuntu", "fedora", "opensuse-leap", "sles", "windows":
	default:
		v = majorOf(v)
	}
	if v == "" {
		return id
	}
	return id + "-" + v
}

// EntriesFor returns the entries that are meant for the server's release.
func EntriesFor(entries []Entry, srv model.Server) []Entry {
	tag := OSTag(srv)
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.OS == "" || tag == "" || e.OS == tag {
			out = append(out, e)
		}
	}
	return out
}

// Baseline is a named, versioned list of rules.
type Baseline struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        Kind   `json:"kind"`
	OSFamily    string `json:"os_family"` // "", linux or windows
	// OSRelease limits the baseline to releases: comma-separated patterns
	// matched against "<os id> <os version>" and the OS name, for example
	// "ubuntu 24.04, rhel 9*" or "*Server 2019*". Empty means any release.
	OSRelease string `json:"os_release"`
	// NativeEnforce also keeps the versions of a do-not-install baseline out
	// with the host's own package manager (a pin, a version lock, a hidden KB).
	NativeEnforce bool `json:"native_enforce"`
	// CacheMode is "repo_first" (use the repositories, fall back to the patch
	// cache for versions they no longer offer) or "cache_only".
	CacheMode string `json:"cache_mode"`
	// LatestRev is the newest approved revision; PendingRevs counts the
	// revisions still waiting for approval.
	LatestRev   int `json:"latest_rev"`
	PendingRevs int `json:"pending_revs"`
	// SourceGroupID names the group whose successful deployments publish a
	// new revision; RequireApproval holds each one back until approved.
	SourceGroupID   *int64 `json:"source_group_id"`
	RequireApproval bool   `json:"require_approval"`
	Assigned        int    `json:"assigned"` // number of assignments
	// Sources counts the source servers a tracking baseline still has.
	Sources int `json:"sources"`
	// SourceIDs is only read when a tracking baseline is created.
	SourceIDs []int64   `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Revision is one immutable numbered version of a baseline's entries.
type Revision struct {
	BaselineID         int64     `json:"baseline_id"`
	Rev                int       `json:"rev"`
	Entries            []Entry   `json:"entries"`
	Note               string    `json:"note"`
	CreatedBy          string    `json:"created_by"`
	SourceDeploymentID *int64    `json:"source_deployment_id"`
	CreatedAt          time.Time `json:"created_at"`
	// Approved is false while a published revision waits for approval.
	Approved   bool       `json:"approved"`
	ApprovedBy string     `json:"approved_by"`
	ApprovedAt *time.Time `json:"approved_at"`
}

// Assignment ties a baseline to one group or one server. PinnedRev nil
// means "follow the newest revision".
type Assignment struct {
	ID         int64     `json:"id"`
	BaselineID int64     `json:"baseline_id"`
	GroupID    *int64    `json:"group_id"`
	ServerID   *int64    `json:"server_id"`
	PinnedRev  *int      `json:"pinned_rev"`
	CreatedAt  time.Time `json:"created_at"`
}

// Hold keeps a package out of plans for a group or a server.
type Hold struct {
	ID          int64  `json:"id"`
	GroupID     *int64 `json:"group_id"`
	ServerID    *int64 `json:"server_id"`
	Name        string `json:"name"`
	VersionGlob string `json:"version_glob"`
	Reason      string `json:"reason"`
	// Native also sets the host's own lock for the installed version.
	Native    bool      `json:"native"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Matches reports whether the hold covers package name at version v.
func (h Hold) Matches(name, v string) bool {
	if !strings.EqualFold(h.Name, name) {
		return false
	}
	if h.VersionGlob == "" {
		return true
	}
	ok, err := path.Match(h.VersionGlob, v)
	return err == nil && ok
}

// ValidateName checks a baseline or hold name.
func validName(s string) error {
	if strings.TrimSpace(s) == "" || len(s) > 200 {
		return errors.New("name is required (at most 200 characters)")
	}
	return nil
}

// MatchVersion reports whether version v satisfies a do-not-install
// specification: a glob ("1.24.*", "*"), or a range of comparisons joined
// by commas (">=1.2,<1.5"). "=" and no operator mean an exact match.
func MatchVersion(spec, v string) bool {
	spec = strings.TrimSpace(spec)
	if isRange(spec) {
		terms, err := parseRange(spec)
		if err != nil {
			return false
		}
		for _, t := range terms {
			c := store.CompareVersions(v, t.v)
			ok := false
			switch t.op {
			case ">=":
				ok = c >= 0
			case ">":
				ok = c > 0
			case "<=":
				ok = c <= 0
			case "<":
				ok = c < 0
			case "=":
				ok = c == 0
			}
			if !ok {
				return false
			}
		}
		return true
	}
	ok, err := path.Match(spec, v)
	return err == nil && (ok || spec == v)
}

func isRange(spec string) bool {
	return strings.HasPrefix(spec, ">") || strings.HasPrefix(spec, "<") || strings.HasPrefix(spec, "=")
}

type rangeTerm struct{ op, v string }

func parseRange(spec string) ([]rangeTerm, error) {
	var out []rangeTerm
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		op := ""
		for _, o := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(part, o) {
				op = o
				break
			}
		}
		v := strings.TrimSpace(strings.TrimPrefix(part, op))
		if op == "" || v == "" {
			return nil, fmt.Errorf("bad range term %q", part)
		}
		out = append(out, rangeTerm{op, v})
	}
	return out, nil
}

// ValidateEntries checks the entries of a revision. Standard and minimum
// entries need an exact version; do-not-install entries take a glob or a
// range. No (name, arch) may repeat within a revision.
func ValidateEntries(kind Kind, es []Entry) error {
	if len(es) == 0 {
		return errors.New("a revision needs at least one entry")
	}
	seen := map[string]bool{}
	for i := range es {
		e := &es[i]
		e.Name, e.Arch, e.Version = strings.TrimSpace(e.Name), strings.TrimSpace(e.Arch), strings.TrimSpace(e.Version)
		if e.OS = strings.ToLower(strings.TrimSpace(e.OS)); e.OS != "" && !kind.Exact() {
			return fmt.Errorf("entry %d (%s): only exact versions can be limited to a release", i+1, e.Name)
		}
		if e.Name == "" {
			return fmt.Errorf("entry %d: name is required", i+1)
		}
		if e.Version == "" {
			return fmt.Errorf("entry %d (%s): version is required", i+1, e.Name)
		}
		if strings.EqualFold(e.Name, ReleaseEntry) {
			e.Name = ReleaseEntry
			if kind != KindStandard {
				return fmt.Errorf("entry %d: a release pin belongs in a standard baseline", i+1)
			}
			if !releaseVer.MatchString(e.Version) || e.Arch != "" {
				return fmt.Errorf("entry %d: a release pin is an Amazon Linux 2023 or 2027 release such as 2023.6.20241010", i+1)
			}
			if seen[ReleaseEntry] {
				return fmt.Errorf("entry %d: a baseline pins one release", i+1)
			}
			seen[ReleaseEntry] = true
			continue
		}
		switch kind {
		case KindDeny:
			if isRange(e.Version) {
				if _, err := parseRange(e.Version); err != nil {
					return fmt.Errorf("entry %d (%s): %v", i+1, e.Name, err)
				}
			} else if _, err := path.Match(e.Version, ""); err != nil {
				return fmt.Errorf("entry %d (%s): bad version pattern: %v", i+1, e.Name, err)
			}
		default:
			if strings.ContainsAny(e.Version, "*?[<>=,") {
				return fmt.Errorf("entry %d (%s): a %s baseline needs an exact version, not a pattern", i+1, e.Name, kind)
			}
		}
		k := strings.ToLower(e.Name) + "/" + e.Arch + "@" + e.OS
		if seen[k] && kind != KindDeny {
			return fmt.Errorf("entry %d: %s appears twice", i+1, e.Name)
		}
		seen[k] = true
	}
	return nil
}

// ValidateOSRelease checks release patterns.
func ValidateOSRelease(s string) error {
	for _, p := range releasePatterns(s) {
		if _, err := path.Match(strings.ToLower(p), ""); err != nil {
			return fmt.Errorf("release pattern %q: %v", p, err)
		}
	}
	return nil
}

// ReleaseMatches reports whether a server runs a release the baseline
// covers. A server whose OS is not known yet is covered.
func (b Baseline) ReleaseMatches(osID, osVersion, osName string) bool {
	pats := releasePatterns(b.OSRelease)
	if len(pats) == 0 || osID == "" && osVersion == "" && osName == "" {
		return true
	}
	hay := []string{strings.ToLower(strings.TrimSpace(osID + " " + osVersion)), strings.ToLower(osName)}
	for _, p := range pats {
		for _, h := range hay {
			if ok, _ := path.Match(p, h); ok {
				return true
			}
		}
	}
	return false
}

func releasePatterns(s string) []string {
	var out []string
	for _, p := range strings.Split(strings.ToLower(s), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// AppliesTo reports whether the baseline covers the server's OS family and release.
func (b Baseline) AppliesTo(srv model.Server) bool {
	if b.OSFamily != "" && srv.OSFamily != "" && b.OSFamily != srv.OSFamily {
		return false
	}
	return b.ReleaseMatches(srv.OSID, srv.OSVersion, srv.OSName)
}
