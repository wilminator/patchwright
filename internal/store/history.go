package store

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Package history ("update history as detected by this app").
//
// Patchwright cannot read a package manager's own transaction log on every
// OS, but it does keep each server's full inventory. So history is derived:
// every successful scan compares the previous inventory with the new one
// inside the same transaction that replaces it (SaveScanResult), and each
// difference becomes a package_history row. Doing it in the same
// transaction means two concurrent scans can never both diff against the
// same "previous" inventory and record a change twice.

// Change kinds stored in package_history.change.
const (
	ChangeInstalled  = "installed"
	ChangeUpgraded   = "upgraded"
	ChangeDowngraded = "downgraded"
	ChangeRemoved    = "removed"
	ChangeOS         = "os_changed" // Name is "os"; versions are "<os name> <os version>"
	ChangeBaseline   = "baseline"   // first scan of a server; NewVersion is the package count
)

// PackageChange is one package_history row, joined with the server name so
// reports can show it without a second lookup.
type PackageChange struct {
	ID         int64     `json:"id"`
	ServerID   int64     `json:"server_id"`
	ServerName string    `json:"server_name"`
	Name       string    `json:"name"`
	Arch       string    `json:"arch"`
	OldVersion string    `json:"old_version"`
	NewVersion string    `json:"new_version"`
	Change     string    `json:"change"`
	DetectedAt time.Time `json:"detected_at"`
	JobID      *int64    `json:"job_id"`
}

// HistoryFilter narrows ListPackageHistory. All fields are optional.
type HistoryFilter struct {
	ServerID *int64
	GroupID  *int64     // only servers in this group (a user-chosen filter)
	Scope    []int64    // RBAC: non-nil = only servers in any of these groups; empty matches nothing
	Since    *time.Time // detected_at >= Since
	Until    *time.Time // detected_at < Until
	Query    string     // substring of the package name (ILIKE)
	Change   string     // exact change kind
	Limit    int        // 0 = no limit (CSV export)
	Offset   int
}

type jobIDKey struct{}

// WithJobID returns ctx tagged with the job that is saving a scan, so
// SaveScanResult can link history rows to it. It is optional: without it
// SaveScanResult falls back to the server's running job (see
// detectingJob). A context value is used instead of a new ScanResult field
// or parameter so the Store interface stays unchanged.
func WithJobID(ctx context.Context, jobID int64) context.Context {
	return context.WithValue(ctx, jobIDKey{}, jobID)
}

// prevInventory is what a server looked like before the scan being saved.
type prevInventory struct {
	scanned   bool // a successful scan was saved before (os_family is only set by one)
	osName    string
	osVersion string
	packages  []pkgKeyVersion
}

type pkgKeyVersion struct{ name, arch, version string }

// loadPrevious reads the server's previous OS and inventory and locks the
// server row (FOR UPDATE), so a concurrent scan of the same server waits
// until this transaction commits and then diffs against our result.
func loadPrevious(ctx context.Context, tx pgx.Tx, serverID int64) (prevInventory, error) {
	var (
		prev     prevInventory
		osFamily string
	)
	err := tx.QueryRow(ctx, `SELECT os_family, os_name, os_version FROM servers WHERE id = $1 FOR UPDATE`,
		serverID).Scan(&osFamily, &prev.osName, &prev.osVersion)
	if err != nil {
		return prev, mapErr(err)
	}
	prev.scanned = osFamily != ""
	rows, err := tx.Query(ctx, `SELECT name, arch, version FROM server_packages WHERE server_id = $1`, serverID)
	if err != nil {
		return prev, err
	}
	defer rows.Close()
	for rows.Next() {
		var k pkgKeyVersion
		if err := rows.Scan(&k.name, &k.arch, &k.version); err != nil {
			return prev, err
		}
		prev.packages = append(prev.packages, k)
	}
	if !prev.scanned && len(prev.packages) > 0 {
		prev.scanned = true // defensive: inventory without OS info still counts
	}
	return prev, rows.Err()
}

// detectingJob finds the job to credit with the changes: the id from
// WithJobID if present, otherwise the server's running job, preferring an
// install/reboot over a scan (an install's follow-up scan is what sees the
// upgrades). It returns nil when nothing is running (e.g. tests, imports).
func detectingJob(ctx context.Context, tx pgx.Tx, serverID int64) (*int64, error) {
	if id, ok := ctx.Value(jobIDKey{}).(int64); ok && id > 0 {
		return &id, nil
	}
	var id int64
	err := tx.QueryRow(ctx, `
		SELECT id FROM jobs WHERE server_id = $1 AND status = 'running'
		ORDER BY (kind = 'scan'), id DESC LIMIT 1`, serverID).Scan(&id)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// recordHistory writes the differences between prev and the new scan r.
func recordHistory(ctx context.Context, tx pgx.Tx, serverID int64, prev prevInventory, r ScanResult) error {
	jobID, err := detectingJob(ctx, tx, serverID)
	if err != nil {
		return err
	}
	var changes []PackageChange
	if !prev.scanned {
		// First scan: recording every package as "installed" would flood
		// the report with thousands of rows that only mean "Patchwright
		// started watching this server". One marker row says that instead.
		changes = append(changes, PackageChange{Name: "inventory", Change: ChangeBaseline,
			NewVersion: strconv.Itoa(len(r.Packages))})
	} else {
		oldOS := strings.TrimSpace(prev.osName + " " + prev.osVersion)
		newOS := strings.TrimSpace(r.OSName + " " + r.OSVersion)
		if oldOS != newOS {
			changes = append(changes, PackageChange{Name: "os", Change: ChangeOS,
				OldVersion: oldOS, NewVersion: newOS})
		}
		changes = append(changes, diffPackages(prev.packages, r)...)
	}
	if len(changes) == 0 {
		return nil
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"package_history"},
		[]string{"server_id", "name", "arch", "old_version", "new_version", "change", "job_id"},
		pgx.CopyFromSlice(len(changes), func(i int) ([]any, error) {
			c := changes[i]
			return []any{serverID, c.Name, c.Arch, c.OldVersion, c.NewVersion, c.Change, jobID}, nil
		}))
	return err
}

// diffPackages compares two inventories keyed by (name, arch).
//
// A key can hold several versions at once (RPM installs kernels side by
// side), so each key is compared as a set of versions:
//   - exactly one old and one new version that differ: upgraded or
//     downgraded, decided by CompareVersions;
//   - otherwise every version only in the new set is "installed" and
//     every version only in the old set is "removed" (a new kernel next to
//     the old one is an install, not an upgrade).
//
// The result is sorted by name, arch, change so tests and reports are
// deterministic.
func diffPackages(old []pkgKeyVersion, r ScanResult) []PackageChange {
	type key struct{ name, arch string }
	before := map[key]map[string]bool{}
	after := map[key]map[string]bool{}
	add := func(m map[key]map[string]bool, k key, v string) {
		if m[k] == nil {
			m[k] = map[string]bool{}
		}
		m[k][v] = true
	}
	for _, p := range old {
		add(before, key{p.name, p.arch}, p.version)
	}
	for _, p := range r.Packages {
		add(after, key{p.Name, p.Arch}, p.Version)
	}
	keys := map[key]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var out []PackageChange
	for k := range keys {
		var gone, came []string
		for v := range before[k] {
			if !after[k][v] {
				gone = append(gone, v)
			}
		}
		for v := range after[k] {
			if !before[k][v] {
				came = append(came, v)
			}
		}
		sort.Strings(gone)
		sort.Strings(came)
		if len(before[k]) == 1 && len(after[k]) == 1 && len(gone) == 1 && len(came) == 1 {
			c := ChangeUpgraded
			if CompareVersions(gone[0], came[0]) > 0 {
				c = ChangeDowngraded
			}
			out = append(out, PackageChange{Name: k.name, Arch: k.arch, OldVersion: gone[0], NewVersion: came[0], Change: c})
			continue
		}
		for _, v := range came {
			out = append(out, PackageChange{Name: k.name, Arch: k.arch, NewVersion: v, Change: ChangeInstalled})
		}
		for _, v := range gone {
			out = append(out, PackageChange{Name: k.name, Arch: k.arch, OldVersion: v, Change: ChangeRemoved})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		if a.Change != b.Change {
			return a.Change < b.Change
		}
		return a.OldVersion+a.NewVersion < b.OldVersion+b.NewVersion
	})
	return out
}

// CompareVersions orders two package version strings (-1, 0, +1), close
// enough to rpmvercmp / dpkg for deciding "upgrade or downgrade":
//   - an optional numeric epoch "N:" wins over everything else;
//   - the rest is split into runs of digits and runs of letters, other
//     characters only separate runs; digit runs compare as numbers, letter
//     runs as strings, and a digit run beats a letter run;
//   - "~" sorts before anything, even the end of the string, so
//     "1.0~rc1" < "1.0" as in Debian.
//
// It lives here rather than reusing catalog.CompareVersions because the
// catalog package imports store (an import cycle) and is tuned for
// application versions, not distro package versions.
func CompareVersions(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	return compareRest(ra, rb)
}

func splitEpoch(v string) (int64, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if n, err := strconv.ParseInt(v[:i], 10, 64); err == nil {
			return n, v[i+1:]
		}
	}
	return 0, v
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func compareRest(a, b string) int {
	for {
		// Skip separators, but stop at "~", which is significant.
		for len(a) > 0 && !isDigit(a[0]) && !isAlpha(a[0]) && a[0] != '~' {
			a = a[1:]
		}
		for len(b) > 0 && !isDigit(b[0]) && !isAlpha(b[0]) && b[0] != '~' {
			b = b[1:]
		}
		if (len(a) > 0 && a[0] == '~') || (len(b) > 0 && b[0] == '~') {
			switch {
			case len(a) == 0 || a[0] != '~':
				return 1
			case len(b) == 0 || b[0] != '~':
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if len(a) == 0 || len(b) == 0 {
			switch {
			case len(a) == len(b):
				return 0
			case len(a) == 0:
				return -1
			default:
				return 1
			}
		}
		digits := isDigit(a[0])
		if digits != isDigit(b[0]) {
			if digits {
				return 1
			}
			return -1
		}
		ra, rest1 := takeRun(a, digits)
		rb, rest2 := takeRun(b, digits)
		if digits {
			ra, rb = strings.TrimLeft(ra, "0"), strings.TrimLeft(rb, "0")
			if len(ra) != len(rb) {
				if len(ra) < len(rb) {
					return -1
				}
				return 1
			}
		}
		if c := strings.Compare(ra, rb); c != 0 {
			return c
		}
		a, b = rest1, rest2
	}
}

func takeRun(s string, digits bool) (string, string) {
	i := 0
	for i < len(s) && (digits && isDigit(s[i]) || !digits && isAlpha(s[i])) {
		i++
	}
	return s[:i], s[i:]
}

// ListPackageHistory returns history rows newest first.
func (p *PG) ListPackageHistory(ctx context.Context, f HistoryFilter) ([]PackageChange, error) {
	var (
		where []string
		args  []any
	)
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.ServerID != nil {
		where = append(where, "h.server_id = "+arg(*f.ServerID))
	}
	if f.GroupID != nil {
		where = append(where, "EXISTS (SELECT 1 FROM group_servers g WHERE g.server_id = h.server_id AND g.group_id = "+arg(*f.GroupID)+")")
	}
	if f.Scope != nil {
		where = append(where, "EXISTS (SELECT 1 FROM group_servers g WHERE g.server_id = h.server_id AND g.group_id = ANY("+arg(f.Scope)+"))")
	}
	if f.Since != nil {
		where = append(where, "h.detected_at >= "+arg(*f.Since))
	}
	if f.Until != nil {
		where = append(where, "h.detected_at < "+arg(*f.Until))
	}
	if f.Query != "" {
		where = append(where, "h.name ILIKE "+arg("%"+escapeLike(f.Query)+"%"))
	}
	if f.Change != "" {
		where = append(where, "h.change = "+arg(f.Change))
	}
	q := `SELECT h.id, h.server_id, s.name, h.name, h.arch, h.old_version, h.new_version,
			h.change, h.detected_at, h.job_id
		FROM package_history h JOIN servers s ON s.id = h.server_id`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY h.id DESC"
	if f.Limit > 0 {
		q += " LIMIT " + arg(f.Limit)
	}
	if f.Offset > 0 {
		q += " OFFSET " + arg(f.Offset)
	}
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PackageChange{}
	for rows.Next() {
		var c PackageChange
		if err := rows.Scan(&c.ID, &c.ServerID, &c.ServerName, &c.Name, &c.Arch, &c.OldVersion,
			&c.NewVersion, &c.Change, &c.DetectedAt, &c.JobID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
