package cveindex

import (
	"context"
	"embed"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Migrations holds this package's goose SQL migrations (01201+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_cveindex_version"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Store keeps advisories and CVE details.
type Store struct{ DB DB }

// NewStore returns a Store over db.
func NewStore(db DB) *Store { return &Store{DB: db} }

// ReplaceFixes swaps all fixes of one ecosystem for the given list.
func (s *Store) ReplaceFixes(ctx context.Context, ecosystem string, fixes []Fix) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM cve_fixes WHERE ecosystem=$1`, ecosystem); err != nil {
		return err
	}
	b := &pgx.Batch{}
	for _, f := range fixes {
		b.Queue(`INSERT INTO cve_fixes (ecosystem, cve, advisory, package, fixed) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (ecosystem, cve, package) DO UPDATE SET advisory=EXCLUDED.advisory, fixed=EXCLUDED.fixed`,
			ecosystem, f.CVE, f.Advisory, f.Package, f.Fixed)
	}
	br := tx.SendBatch(ctx, b)
	for range fixes {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return err
		}
	}
	if err := br.Close(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cve_advisory_sync (ecosystem, synced_at, fix_count, last_error) VALUES ($1, now(), $2, '')
		ON CONFLICT (ecosystem) DO UPDATE SET synced_at=now(), fix_count=$2, last_error=''`, ecosystem, len(fixes)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SetSyncError records a failed sync, keeping the old fixes.
func (s *Store) SetSyncError(ctx context.Context, ecosystem, msg string) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO cve_advisory_sync (ecosystem, synced_at, fix_count, last_error) VALUES ($1, 'epoch', 0, $2)
		ON CONFLICT (ecosystem) DO UPDATE SET last_error=$2`, ecosystem, msg)
	return err
}

// FixesFor returns the stored fixes of an ecosystem for the named packages.
func (s *Store) FixesFor(ctx context.Context, ecosystem string, packages []string) ([]Fix, error) {
	rows, err := s.DB.Query(ctx, `SELECT cve, advisory, package, fixed FROM cve_fixes
		WHERE ecosystem=$1 AND package = ANY($2)`, ecosystem, packages)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Fix
	for rows.Next() {
		var f Fix
		if err := rows.Scan(&f.CVE, &f.Advisory, &f.Package, &f.Fixed); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SaveRecord stores CVE details.
func (s *Store) SaveRecord(ctx context.Context, c CVE) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO cve_records (id, description, cvss, published, fetched_at) VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (id) DO UPDATE SET description=$2, cvss=$3, published=$4, fetched_at=now()`,
		c.ID, c.Description, c.CVSS, c.Published)
	return err
}

// Records returns the stored details for the given CVE IDs.
func (s *Store) Records(ctx context.Context, ids []string) (map[string]CVE, error) {
	rows, err := s.DB.Query(ctx, `SELECT id, description, cvss, published FROM cve_records WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CVE{}
	for rows.Next() {
		var c CVE
		var score float32
		if err := rows.Scan(&c.ID, &c.Description, &score, &c.Published); err != nil {
			return nil, err
		}
		c.CVSS = float64(score)
		out[c.ID] = c
	}
	return out, rows.Err()
}

// SyncStatus is the last advisory import of one ecosystem.
type SyncStatus struct {
	Ecosystem string    `json:"ecosystem"`
	SyncedAt  time.Time `json:"synced_at"`
	FixCount  int       `json:"fix_count"`
	LastError string    `json:"last_error"`
}

// SyncStatuses lists the import status of every ecosystem.
func (s *Store) SyncStatuses(ctx context.Context) ([]SyncStatus, error) {
	rows, err := s.DB.Query(ctx, `SELECT ecosystem, synced_at, fix_count, last_error FROM cve_advisory_sync ORDER BY ecosystem`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SyncStatus{}
	for rows.Next() {
		var st SyncStatus
		if err := rows.Scan(&st.Ecosystem, &st.SyncedAt, &st.FixCount, &st.LastError); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ReplaceExploits swaps the whole exploit index for the given one.
func (s *Store) ReplaceExploits(ctx context.Context, m map[string][]Exploit) (int, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM cve_exploits`); err != nil {
		return 0, err
	}
	b := &pgx.Batch{}
	n := 0
	for cve, list := range m {
		for _, e := range list {
			b.Queue(`INSERT INTO cve_exploits (cve, edb_id, description, platform, kind, verified) VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT DO NOTHING`, cve, e.EDBID, e.Description, e.Platform, e.Type, e.Verified)
			n++
		}
	}
	br := tx.SendBatch(ctx, b)
	for i := 0; i < n; i++ {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return 0, err
		}
	}
	if err := br.Close(); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cve_exploit_sync (only_row, synced_at, links) VALUES (true, now(), $1)
		ON CONFLICT (only_row) DO UPDATE SET synced_at=now(), links=$1`, n); err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// ExploitSyncedAt says when the exploit index was last imported; ok is false
// if it never was.
func (s *Store) ExploitSyncedAt(ctx context.Context) (time.Time, bool, error) {
	return s.maxSynced(ctx, `SELECT max(synced_at) FROM cve_exploit_sync`)
}

// MSRCSyncedAt says when Microsoft CVE data was last imported; ok is false
// if it never was.
func (s *Store) MSRCSyncedAt(ctx context.Context) (time.Time, bool, error) {
	return s.maxSynced(ctx, `SELECT max(synced_at) FROM msrc_sync`)
}

// ExploitsFor returns the known public exploits of the given CVEs.
func (s *Store) ExploitsFor(ctx context.Context, ids []string) (map[string][]Exploit, error) {
	rows, err := s.DB.Query(ctx, `SELECT cve, edb_id, description, platform, kind, verified FROM cve_exploits WHERE cve = ANY($1) ORDER BY cve, edb_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Exploit{}
	for rows.Next() {
		var cve string
		var e Exploit
		if err := rows.Scan(&cve, &e.EDBID, &e.Description, &e.Platform, &e.Type, &e.Verified); err != nil {
			return nil, err
		}
		out[cve] = append(out[cve], e)
	}
	return out, rows.Err()
}

// SaveMSRCMonth stores one month's CVE-to-KB links.
func (s *Store) SaveMSRCMonth(ctx context.Context, month string, links []KBCVE) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	b := &pgx.Batch{}
	for _, l := range links {
		b.Queue(`INSERT INTO msrc_kb_cves (kb, cve, title, cvss, exploited) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (kb, cve) DO UPDATE SET title=$3, cvss=$4, exploited=$5`, l.KB, l.CVE, l.Title, l.CVSS, l.Exploited)
	}
	br := tx.SendBatch(ctx, b)
	for range links {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return err
		}
	}
	if err := br.Close(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO msrc_sync (month, synced_at, links) VALUES ($1, now(), $2)
		ON CONFLICT (month) DO UPDATE SET synced_at=now(), links=$2`, month, len(links)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// CVEsForKBs returns the CVEs each KB fixes (keys are upper-case KB numbers).
func (s *Store) CVEsForKBs(ctx context.Context, kbs []string) (map[string][]KBCVE, error) {
	rows, err := s.DB.Query(ctx, `SELECT kb, cve, title, cvss, exploited FROM msrc_kb_cves WHERE kb = ANY($1) ORDER BY kb, cvss DESC, cve`, kbs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]KBCVE{}
	for rows.Next() {
		var l KBCVE
		var score float32
		if err := rows.Scan(&l.KB, &l.CVE, &l.Title, &score, &l.Exploited); err != nil {
			return nil, err
		}
		l.CVSS = float64(score)
		out[l.KB] = append(out[l.KB], l)
	}
	return out, rows.Err()
}

// InstalledNames returns the names of the packages of one format ("deb" or
// "rpm") installed on any server.
func (s *Store) InstalledNames(ctx context.Context, format string) (map[string]bool, error) {
	src := "dpkg"
	if format == "rpm" {
		src = "rpm"
	}
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT name FROM server_packages WHERE source = $1`, src)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

func (s *Store) maxSynced(ctx context.Context, query string) (time.Time, bool, error) {
	rows, err := s.DB.Query(ctx, query)
	if err != nil {
		return time.Time{}, false, err
	}
	defer rows.Close()
	var at *time.Time
	if rows.Next() {
		if err := rows.Scan(&at); err != nil {
			return time.Time{}, false, err
		}
	}
	if err := rows.Err(); err != nil || at == nil {
		return time.Time{}, false, err
	}
	return *at, true, nil
}
