package importer

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose migrations (00400+). The binary
// runs them after the core store migrations because they reference the
// servers and credentials tables, e.g.
//
//	store.RunGooseMigrations(ctx, pool, importer.Migrations, "migrations", "goose_importer_version")
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is the goose version table for this package.
const MigrationsTable = "goose_importer_version"

// ApplyOptions tune what apply does with the selected candidates. A saved
// source stores its defaults; the apply request can override them.
type ApplyOptions struct {
	// CredentialID is used for new servers whose candidate names no
	// credential. Existing servers keep theirs.
	CredentialID *int64 `json:"credential_id,omitempty"`
	// Transports, when set, replace the source's suggestion for new
	// servers (e.g. force ["ssh"] for Windows hosts running OpenSSH).
	Transports []string `json:"transports,omitempty"`
	// GroupID adds every applied server to this existing group.
	GroupID *int64 `json:"group_id,omitempty"`
	// Tags are added to every applied server, e.g. "imported".
	Tags []string `json:"tags,omitempty"`
	// CreateGroups creates suggested groups that do not exist yet (AD OU
	// paths, the CSV groups column). Off by default so a typo in a CSV
	// does not quietly create a new RBAC scope.
	CreateGroups bool `json:"create_groups,omitempty"`
	// SnapshotTargets maps new and matched servers to the cloud VM they
	// came from (server_snapshot_targets), unless one is already set.
	SnapshotTargets bool `json:"snapshot_targets,omitempty"`
}

// SourceConfig is a saved import source.
type SourceConfig struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Kind         string          `json:"kind"`
	Settings     json.RawMessage `json:"settings"`
	CredentialID *int64          `json:"credential_id"` // AD bind account
	ProviderID   *int64          `json:"provider_id"`   // cloud: snapshot provider to borrow
	Defaults     ApplyOptions    `json:"defaults"`
	// IntervalMinutes > 0 re-runs the source on a schedule.
	IntervalMinutes int        `json:"interval_minutes"`
	AutoAdd         bool       `json:"auto_add"`
	NextRunAt       *time.Time `json:"next_run_at"`
	LastRunID       *int64     `json:"last_run_id"`
	LastRun         *Run       `json:"last_run,omitempty"` // filled by the service, without items
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// Run is one preview or apply.
type Run struct {
	ID          int64     `json:"id"`
	SourceID    *int64    `json:"source_id"`
	Origin      string    `json:"origin"`
	Mode        string    `json:"mode"`    // preview | apply
	Trigger     string    `json:"trigger"` // manual | schedule
	Status      string    `json:"status"`  // ok | error
	Summary     Summary   `json:"summary"`
	Items       []Item    `json:"items,omitempty"`
	Missing     []Missing `json:"missing,omitempty"`
	Error       string    `json:"error,omitempty"`
	RequestedBy string    `json:"requested_by"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
}

// Store is this package's persistence contract.
type Store interface {
	ListSources(ctx context.Context) ([]SourceConfig, error)
	GetSource(ctx context.Context, id int64) (SourceConfig, error)
	CreateSource(ctx context.Context, s SourceConfig) (SourceConfig, error)
	UpdateSource(ctx context.Context, s SourceConfig) (SourceConfig, error)
	DeleteSource(ctx context.Context, id int64) error
	// ClaimDueSource atomically picks one scheduled source whose
	// next_run_at has passed and pushes next_run_at forward by its
	// interval. Several replicas can call it at once; each source is
	// handed to only one of them (FOR UPDATE SKIP LOCKED).
	ClaimDueSource(ctx context.Context, now time.Time) (SourceConfig, bool, error)

	CreateRun(ctx context.Context, r Run) (Run, error) // also sets the source's last_run_id
	GetRun(ctx context.Context, id int64) (Run, error)
	ListRuns(ctx context.Context, sourceID *int64, limit int) ([]Run, error) // newest first, without items

	ListLinks(ctx context.Context) ([]Link, error)
	// UpsertLink creates or re-points a link and stamps last_seen.
	UpsertLink(ctx context.Context, l Link) error
	// TouchLinks stamps last_seen on links still reported by a source.
	TouchLinks(ctx context.Context, origin string, externalIDs []string) error
}

// DB is the subset of pgxpool.Pool the PG store uses.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PG implements Store with hand-written SQL (docs/decisions.md #4).
type PG struct{ DB DB }

// NewPG returns a PG store.
func NewPG(db DB) *PG { return &PG{DB: db} }

var _ Store = (*PG)(nil)

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "23503") {
		return errors.Join(store.ErrConflict, err)
	}
	return err
}

func jsonOr(v any, empty string) []byte {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return []byte(empty)
	}
	return b
}

const sourceCols = `id, name, kind, settings, credential_id, provider_id, defaults, interval_minutes, auto_add, next_run_at, last_run_id, created_at, updated_at`

func scanSource(row pgx.Row) (SourceConfig, error) {
	var s SourceConfig
	var settings, defaults []byte
	err := row.Scan(&s.ID, &s.Name, &s.Kind, &settings, &s.CredentialID, &s.ProviderID, &defaults,
		&s.IntervalMinutes, &s.AutoAdd, &s.NextRunAt, &s.LastRunID, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, mapErr(err)
	}
	s.Settings = settings
	_ = json.Unmarshal(defaults, &s.Defaults)
	return s, nil
}

func (p *PG) ListSources(ctx context.Context) ([]SourceConfig, error) {
	rows, err := p.DB.Query(ctx, `SELECT `+sourceCols+` FROM import_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SourceConfig{}
	for rows.Next() {
		s, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *PG) GetSource(ctx context.Context, id int64) (SourceConfig, error) {
	return scanSource(p.DB.QueryRow(ctx, `SELECT `+sourceCols+` FROM import_sources WHERE id = $1`, id))
}

// nextRun is when a newly saved or rescheduled source first runs: right
// away (well, on the scheduler's next tick) when scheduling is on.
func nextRun(s SourceConfig) *time.Time {
	if s.IntervalMinutes <= 0 {
		return nil
	}
	if s.NextRunAt != nil {
		return s.NextRunAt
	}
	t := time.Now()
	return &t
}

func (p *PG) CreateSource(ctx context.Context, s SourceConfig) (SourceConfig, error) {
	return scanSource(p.DB.QueryRow(ctx, `
		INSERT INTO import_sources (name, kind, settings, credential_id, provider_id, defaults, interval_minutes, auto_add, next_run_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING `+sourceCols,
		s.Name, s.Kind, jsonOr(s.Settings, "{}"), s.CredentialID, s.ProviderID, jsonOr(s.Defaults, "{}"),
		s.IntervalMinutes, s.AutoAdd, nextRun(s)))
}

func (p *PG) UpdateSource(ctx context.Context, s SourceConfig) (SourceConfig, error) {
	return scanSource(p.DB.QueryRow(ctx, `
		UPDATE import_sources SET name = $2, settings = $3, credential_id = $4, provider_id = $5,
			defaults = $6, interval_minutes = $7, auto_add = $8, next_run_at = $9, updated_at = now()
		WHERE id = $1
		RETURNING `+sourceCols,
		s.ID, s.Name, jsonOr(s.Settings, "{}"), s.CredentialID, s.ProviderID, jsonOr(s.Defaults, "{}"),
		s.IntervalMinutes, s.AutoAdd, nextRun(s)))
}

func (p *PG) DeleteSource(ctx context.Context, id int64) error {
	tag, err := p.DB.Exec(ctx, `DELETE FROM import_sources WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (p *PG) ClaimDueSource(ctx context.Context, now time.Time) (SourceConfig, bool, error) {
	s, err := scanSource(p.DB.QueryRow(ctx, `
		UPDATE import_sources SET next_run_at = $1::timestamptz + make_interval(mins => interval_minutes)
		WHERE id = (
			SELECT id FROM import_sources
			WHERE interval_minutes > 0 AND next_run_at IS NOT NULL AND next_run_at <= $1
			ORDER BY next_run_at LIMIT 1
			FOR UPDATE SKIP LOCKED)
		RETURNING `+sourceCols, now))
	if errors.Is(err, store.ErrNotFound) {
		return SourceConfig{}, false, nil
	}
	return s, err == nil, err
}

const runCols = `id, source_id, origin, mode, trigger, status, summary, error, requested_by, started_at, finished_at`

func scanRun(row pgx.Row, extra ...any) (Run, error) {
	var r Run
	var summary []byte
	dest := append([]any{&r.ID, &r.SourceID, &r.Origin, &r.Mode, &r.Trigger, &r.Status, &summary,
		&r.Error, &r.RequestedBy, &r.StartedAt, &r.FinishedAt}, extra...)
	if err := row.Scan(dest...); err != nil {
		return r, mapErr(err)
	}
	_ = json.Unmarshal(summary, &r.Summary)
	return r, nil
}

func (p *PG) CreateRun(ctx context.Context, r Run) (Run, error) {
	if r.StartedAt.IsZero() {
		r.StartedAt = time.Now()
	}
	if r.FinishedAt.IsZero() {
		r.FinishedAt = time.Now()
	}
	var id int64
	err := p.DB.QueryRow(ctx, `
		WITH ins AS (
			INSERT INTO import_runs (source_id, origin, mode, trigger, status, summary, items, missing, error, requested_by, started_at, finished_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			RETURNING id, source_id),
		upd AS (UPDATE import_sources s SET last_run_id = ins.id FROM ins WHERE s.id = ins.source_id)
		SELECT id FROM ins`,
		r.SourceID, r.Origin, r.Mode, r.Trigger, r.Status, jsonOr(r.Summary, "{}"), jsonOr(r.Items, "[]"),
		jsonOr(r.Missing, "[]"), r.Error, r.RequestedBy, r.StartedAt, r.FinishedAt).Scan(&id)
	if err != nil {
		return r, mapErr(err)
	}
	r.ID = id
	return r, nil
}

func (p *PG) GetRun(ctx context.Context, id int64) (Run, error) {
	var items, missing []byte
	r, err := scanRun(p.DB.QueryRow(ctx, `SELECT `+runCols+`, items, missing FROM import_runs WHERE id = $1`, id), &items, &missing)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(items, &r.Items); err != nil {
		return r, err
	}
	_ = json.Unmarshal(missing, &r.Missing)
	return r, nil
}

func (p *PG) ListRuns(ctx context.Context, sourceID *int64, limit int) ([]Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := p.DB.Query(ctx, `SELECT `+runCols+` FROM import_runs
		WHERE $1::bigint IS NULL OR source_id = $1 ORDER BY id DESC LIMIT $2`, sourceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PG) ListLinks(ctx context.Context) ([]Link, error) {
	rows, err := p.DB.Query(ctx, `SELECT server_id, origin, external_id, source_id, reported_name, reported_address FROM import_links`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		var l Link
		if err := rows.Scan(&l.ServerID, &l.Origin, &l.ExternalID, &l.SourceID, &l.Name, &l.Address); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (p *PG) UpsertLink(ctx context.Context, l Link) error {
	_, err := p.DB.Exec(ctx, `
		INSERT INTO import_links (origin, external_id, server_id, source_id, reported_name, reported_address)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (origin, external_id) DO UPDATE
		SET server_id = EXCLUDED.server_id,
		    source_id = COALESCE(EXCLUDED.source_id, import_links.source_id),
		    reported_name = EXCLUDED.reported_name,
		    reported_address = EXCLUDED.reported_address,
		    last_seen = now()`,
		l.Origin, l.ExternalID, l.ServerID, l.SourceID, l.Name, l.Address)
	return mapErr(err)
}

func (p *PG) TouchLinks(ctx context.Context, origin string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := p.DB.Exec(ctx, `UPDATE import_links SET last_seen = now() WHERE origin = $1 AND external_id = ANY($2)`, origin, ids)
	return err
}
