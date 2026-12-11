package discovery

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (00800+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_discovery_version"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Store is the package's hand-written SQL.
type Store struct{ DB DB }

// NewStore returns a Store over db.
func NewStore(db DB) *Store { return &Store{DB: db} }

const defCols = `id, key, name, built_in, enabled, os_family, category, description,
	patterns, cpes, version_methods, created_at`

func scanDef(row pgx.Row) (Definition, error) {
	var d Definition
	var methods []byte
	err := row.Scan(&d.ID, &d.Key, &d.Name, &d.BuiltIn, &d.Enabled, &d.OSFamily, &d.Category,
		&d.Description, &d.Patterns, &d.CPEs, &methods, &d.CreatedAt)
	if err != nil {
		return d, mapErr(err)
	}
	if err := json.Unmarshal(methods, &d.VersionMethods); err != nil {
		return d, fmt.Errorf("definition %s: %w", d.Key, err)
	}
	if d.VersionMethods == nil {
		d.VersionMethods = []VersionMethod{}
	}
	if d.CPEs == nil {
		d.CPEs = []string{}
	}
	return d, nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "23505" || pg.Code == "23503") {
		return fmt.Errorf("%w: %s", store.ErrConflict, pg.Detail)
	}
	return err
}

// DefFilter narrows ListDefinitions.
type DefFilter struct {
	OSFamily    string // matches that OS and "any"
	EnabledOnly bool
}

// ListDefinitions returns definitions ordered by category then name.
func (s *Store) ListDefinitions(ctx context.Context, f DefFilter) ([]Definition, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+defCols+` FROM discovery_definitions
		WHERE ($1 = '' OR os_family IN ($1, 'any')) AND (NOT $2 OR enabled)
		ORDER BY category, name, id`, f.OSFamily, f.EnabledOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Definition{}
	for rows.Next() {
		d, err := scanDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDefinition returns one definition or store.ErrNotFound.
func (s *Store) GetDefinition(ctx context.Context, id int64) (Definition, error) {
	return scanDef(s.DB.QueryRow(ctx, `SELECT `+defCols+` FROM discovery_definitions WHERE id = $1`, id))
}

// GetDefinitions returns the definitions with these ids (unknown ids are
// ignored, disabled ones are returned: the caller chose them).
func (s *Store) GetDefinitions(ctx context.Context, ids []int64) ([]Definition, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+defCols+` FROM discovery_definitions
		WHERE id = ANY($1) ORDER BY name, id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Definition{}
	for rows.Next() {
		d, err := scanDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CreateDefinition inserts a definition. Duplicate key -> store.ErrConflict.
func (s *Store) CreateDefinition(ctx context.Context, d Definition) (Definition, error) {
	m, _ := json.Marshal(nonNilMethods(d.VersionMethods))
	return scanDef(s.DB.QueryRow(ctx, `INSERT INTO discovery_definitions
		(key, name, built_in, enabled, os_family, category, description, patterns, cpes, version_methods)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+defCols,
		d.Key, d.Name, d.BuiltIn, d.Enabled, d.OSFamily, d.Category, d.Description, d.Patterns, nonNilStrings(d.CPEs), m))
}

// UpdateDefinition replaces every editable field (not key or built_in).
func (s *Store) UpdateDefinition(ctx context.Context, d Definition) (Definition, error) {
	m, _ := json.Marshal(nonNilMethods(d.VersionMethods))
	return scanDef(s.DB.QueryRow(ctx, `UPDATE discovery_definitions SET
		name=$2, enabled=$3, os_family=$4, category=$5, description=$6, patterns=$7, cpes=$8, version_methods=$9
		WHERE id=$1 RETURNING `+defCols,
		d.ID, d.Name, d.Enabled, d.OSFamily, d.Category, d.Description, d.Patterns, nonNilStrings(d.CPEs), m))
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMethods(m []VersionMethod) []VersionMethod {
	if m == nil {
		return []VersionMethod{}
	}
	return m
}

// SetEnabled toggles a definition (the only change allowed to built-ins).
func (s *Store) SetEnabled(ctx context.Context, id int64, enabled bool) (Definition, error) {
	return scanDef(s.DB.QueryRow(ctx, `UPDATE discovery_definitions SET enabled=$2 WHERE id=$1
		RETURNING `+defCols, id, enabled))
}

// DeleteDefinition removes a definition and, by cascade, its findings.
func (s *Store) DeleteDefinition(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM discovery_definitions WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// UpsertBuiltin inserts or refreshes a built-in by key. The admin's
// enabled choice survives; a custom definition with the same key is never
// overwritten.
func (s *Store) UpsertBuiltin(ctx context.Context, d Definition) error {
	m, _ := json.Marshal(nonNilMethods(d.VersionMethods))
	_, err := s.DB.Exec(ctx, `INSERT INTO discovery_definitions
		(key, name, built_in, enabled, os_family, category, description, patterns, cpes, version_methods)
		VALUES ($1,$2,true,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (key) DO UPDATE SET name=EXCLUDED.name, os_family=EXCLUDED.os_family,
		  category=EXCLUDED.category, description=EXCLUDED.description,
		  patterns=EXCLUDED.patterns, cpes=EXCLUDED.cpes, version_methods=EXCLUDED.version_methods
		WHERE discovery_definitions.built_in`,
		d.Key, d.Name, d.Enabled, d.OSFamily, d.Category, d.Description, d.Patterns, nonNilStrings(d.CPEs), m)
	return mapErr(err)
}

// ScanMeta describes one finished scan of one server.
type ScanMeta struct {
	ServerID      int64     `json:"server_id"`
	JobID         int64     `json:"job_id"`
	FinishedAt    time.Time `json:"finished_at"`
	Complete      bool      `json:"complete"`
	Note          string    `json:"note"`
	DefinitionIDs []int64   `json:"definition_ids"`
	FilesMatched  int       `json:"files_matched"`
	ElapsedMs     int64     `json:"elapsed_ms"`
}

// SaveScan stores a scan's findings in one transaction. Findings of the
// scanned definitions that were not seen again are removed, but only when
// the scan completed: a walk cut short by its time limit must not erase
// what an earlier, complete walk found. first_seen is kept for files that
// were already known.
func (s *Store) SaveScan(ctx context.Context, m ScanMeta, findings []Finding) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, f := range findings {
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_findings
			(server_id, definition_id, path, real_path, version, version_from, sha256, size_bytes,
			 modified_at, managed_by, managed_name)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (server_id, definition_id, path) DO UPDATE SET
			  real_path=EXCLUDED.real_path, version=EXCLUDED.version, version_from=EXCLUDED.version_from,
			  sha256=EXCLUDED.sha256, size_bytes=EXCLUDED.size_bytes, modified_at=EXCLUDED.modified_at,
			  managed_by=EXCLUDED.managed_by, managed_name=EXCLUDED.managed_name, last_seen=now()`,
			m.ServerID, f.DefinitionID, f.Path, f.RealPath, f.Version, f.VersionFrom, f.SHA256,
			f.SizeBytes, f.ModifiedAt, f.ManagedBy, f.ManagedName); err != nil {
			return mapErr(err)
		}
	}
	if m.Complete {
		// Everything of these definitions not touched by this scan is gone.
		if _, err := tx.Exec(ctx, `DELETE FROM discovery_findings
			WHERE server_id = $1 AND definition_id = ANY($2) AND last_seen < $3`,
			m.ServerID, m.DefinitionIDs, scanStart(ctx, tx)); err != nil {
			return err
		}
	}
	if m.DefinitionIDs == nil {
		m.DefinitionIDs = []int64{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO discovery_scans
		(server_id, job_id, finished_at, complete, note, definition_ids, files_matched, elapsed_ms)
		VALUES ($1,$2,now(),$3,$4,$5,$6,$7)
		ON CONFLICT (server_id) DO UPDATE SET job_id=EXCLUDED.job_id, finished_at=now(),
		  complete=EXCLUDED.complete, note=EXCLUDED.note, definition_ids=EXCLUDED.definition_ids,
		  files_matched=EXCLUDED.files_matched, elapsed_ms=EXCLUDED.elapsed_ms`,
		m.ServerID, nullID(m.JobID), m.Complete, m.Note, m.DefinitionIDs, m.FilesMatched, m.ElapsedMs); err != nil {
		return mapErr(err)
	}
	return mapErr(tx.Commit(ctx))
}

// scanStart is the transaction's start time: rows written by this
// transaction have last_seen = now() = that time, so "older than it" means
// "not seen in this scan".
func scanStart(ctx context.Context, tx pgx.Tx) time.Time {
	var t time.Time
	_ = tx.QueryRow(ctx, `SELECT now()`).Scan(&t)
	return t
}

func nullID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// ListFindings returns a server's findings with their definition names.
func (s *Store) ListFindings(ctx context.Context, serverID int64) ([]FindingRow, error) {
	rows, err := s.DB.Query(ctx, `SELECT f.definition_id, d.key, d.name, d.category, f.path, f.real_path,
			f.version, f.version_from, f.sha256, f.size_bytes, f.modified_at, f.managed_by,
			f.managed_name, f.first_seen, f.last_seen
		FROM discovery_findings f JOIN discovery_definitions d ON d.id = f.definition_id
		WHERE f.server_id = $1 ORDER BY d.name, f.path`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingRow{}
	for rows.Next() {
		var r FindingRow
		r.ServerID = serverID
		if err := rows.Scan(&r.DefinitionID, &r.DefinitionKey, &r.DefinitionName, &r.Category, &r.Path,
			&r.RealPath, &r.Version, &r.VersionFrom, &r.SHA256, &r.SizeBytes, &r.ModifiedAt,
			&r.ManagedBy, &r.ManagedName, &r.FirstSeen, &r.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingRow is a finding with display names and times.
type FindingRow struct {
	Finding
	DefinitionKey  string    `json:"definition_key"`
	DefinitionName string    `json:"definition_name"`
	Category       string    `json:"category"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

// LastScan returns the server's latest scan, or store.ErrNotFound.
func (s *Store) LastScan(ctx context.Context, serverID int64) (ScanMeta, error) {
	var m ScanMeta
	var job *int64
	err := s.DB.QueryRow(ctx, `SELECT server_id, job_id, finished_at, complete, note, definition_ids,
		files_matched, elapsed_ms FROM discovery_scans WHERE server_id = $1`, serverID).
		Scan(&m.ServerID, &job, &m.FinishedAt, &m.Complete, &m.Note, &m.DefinitionIDs, &m.FilesMatched, &m.ElapsedMs)
	if job != nil {
		m.JobID = *job
	}
	return m, mapErr(err)
}

// LoadDefaults returns the admin-saved scan options, or the zero Options
// (all defaults) when none were saved.
func (s *Store) LoadDefaults(ctx context.Context) (Options, error) {
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT options FROM discovery_settings WHERE id = 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Options{}, nil
	}
	if err != nil {
		return Options{}, err
	}
	var o Options
	return o, json.Unmarshal(raw, &o)
}

// SaveDefaults stores the scan options new scans start from.
func (s *Store) SaveDefaults(ctx context.Context, o Options) error {
	raw, _ := json.Marshal(o)
	_, err := s.DB.Exec(ctx, `INSERT INTO discovery_settings (id, options) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET options = EXCLUDED.options`, raw)
	return err
}
