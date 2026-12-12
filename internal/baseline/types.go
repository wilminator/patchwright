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
	"strings"
	"time"
)

// Kind says how a baseline's entries are used.
type Kind string

const (
	KindStandard Kind = "standard" // exact versions to install
	KindMinimum  Kind = "minimum"  // floors: never below
	KindDeny     Kind = "deny"     // versions that must never be installed
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return k == KindStandard || k == KindMinimum || k == KindDeny }

// Entry is one rule of a revision. Name is a package name (Linux) or a KB
// number such as KB5034441 (Windows). Arch "" matches any architecture.
// Version is exact for standard baselines.
type Entry struct {
	Name    string `json:"name"`
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version"`
}

// Baseline is a named, versioned list of rules.
type Baseline struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Kind        Kind      `json:"kind"`
	OSFamily    string    `json:"os_family"` // "", linux or windows
	LatestRev   int       `json:"latest_rev"`
	Assigned    int       `json:"assigned"` // number of assignments
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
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
	ID          int64     `json:"id"`
	GroupID     *int64    `json:"group_id"`
	ServerID    *int64    `json:"server_id"`
	Name        string    `json:"name"`
	VersionGlob string    `json:"version_glob"`
	Reason      string    `json:"reason"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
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

// ValidateEntries checks the entries of a standard revision: each needs a
// name and an exact version, and no (name, arch) may repeat.
func ValidateEntries(kind Kind, es []Entry) error {
	if len(es) == 0 {
		return errors.New("a revision needs at least one entry")
	}
	seen := map[string]bool{}
	for i := range es {
		e := &es[i]
		e.Name, e.Arch, e.Version = strings.TrimSpace(e.Name), strings.TrimSpace(e.Arch), strings.TrimSpace(e.Version)
		if e.Name == "" {
			return fmt.Errorf("entry %d: name is required", i+1)
		}
		if e.Version == "" {
			return fmt.Errorf("entry %d (%s): version is required", i+1, e.Name)
		}
		if kind == KindStandard && strings.ContainsAny(e.Version, "*?[") {
			return fmt.Errorf("entry %d (%s): a standard baseline needs an exact version, not a pattern", i+1, e.Name)
		}
		k := strings.ToLower(e.Name) + "/" + e.Arch
		if seen[k] {
			return fmt.Errorf("entry %d: %s appears twice", i+1, e.Name)
		}
		seen[k] = true
	}
	return nil
}
