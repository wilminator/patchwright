package baseline

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (00900+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_baseline_version"

// DB is the subset of pgx the store uses.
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

const baselineCols = `b.id, b.name, b.description, b.kind, b.os_family, b.os_release, b.native_enforce, b.cache_mode,
	COALESCE((SELECT max(rev) FROM baseline_revisions r WHERE r.baseline_id = b.id AND r.approved), 0),
	(SELECT count(*) FROM baseline_revisions r WHERE r.baseline_id = b.id AND NOT r.approved),
	b.source_group_id, b.require_approval,
	(SELECT count(*) FROM baseline_assignments a WHERE a.baseline_id = b.id),
	(SELECT count(*) FROM baseline_sources x WHERE x.baseline_id = b.id),
	b.created_at, b.updated_at`

func scanBaseline(row pgx.Row) (Baseline, error) {
	var b Baseline
	err := row.Scan(&b.ID, &b.Name, &b.Description, &b.Kind, &b.OSFamily, &b.OSRelease, &b.NativeEnforce, &b.CacheMode, &b.LatestRev, &b.PendingRevs, &b.SourceGroupID, &b.RequireApproval, &b.Assigned, &b.Sources, &b.CreatedAt, &b.UpdatedAt)
	return b, mapErr(err)
}

// CreateBaseline inserts the baseline and its revision 1 in one transaction.
func (s *Store) CreateBaseline(ctx context.Context, b Baseline, entries []Entry, by string) (Baseline, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return Baseline{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var id int64
	if b.CacheMode == "" {
		b.CacheMode = "repo_first"
	}
	if err := tx.QueryRow(ctx, `INSERT INTO baselines (name, description, kind, os_family, os_release, native_enforce, cache_mode)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`, b.Name, b.Description, b.Kind, b.OSFamily, b.OSRelease, b.NativeEnforce, b.CacheMode).Scan(&id); err != nil {
		return Baseline{}, mapErr(err)
	}
	raw, _ := json.Marshal(entries)
	if _, err := tx.Exec(ctx, `INSERT INTO baseline_revisions (baseline_id, rev, entries, note, created_by)
		VALUES ($1, 1, $2, 'first revision', $3)`, id, raw, by); err != nil {
		return Baseline{}, mapErr(err)
	}
	for _, sid := range b.SourceIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO baseline_sources (baseline_id, server_id) VALUES ($1, $2)`, id, sid); err != nil {
			return Baseline{}, mapErr(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Baseline{}, err
	}
	return s.GetBaseline(ctx, id)
}

// ListBaselines returns every baseline by name.
func (s *Store) ListBaselines(ctx context.Context) ([]Baseline, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+baselineCols+` FROM baselines b ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Baseline{}
	for rows.Next() {
		b, err := scanBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetBaseline returns one baseline or store.ErrNotFound.
func (s *Store) GetBaseline(ctx context.Context, id int64) (Baseline, error) {
	return scanBaseline(s.DB.QueryRow(ctx, `SELECT `+baselineCols+` FROM baselines b WHERE b.id = $1`, id))
}

// UpdateBaseline changes the name, description and cache mode (never the kind).
func (s *Store) UpdateBaseline(ctx context.Context, id int64, name, desc, cacheMode string) (Baseline, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE baselines SET name = $2, description = $3, cache_mode = $4, updated_at = now() WHERE id = $1`, id, name, desc, cacheMode)
	if err != nil {
		return Baseline{}, mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return Baseline{}, store.ErrNotFound
	}
	return s.GetBaseline(ctx, id)
}

// SetScope changes the release scope and the native-enforcement switch.
func (s *Store) SetScope(ctx context.Context, id int64, osRelease string, native bool) (Baseline, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE baselines SET os_release = $2, native_enforce = $3, updated_at = now() WHERE id = $1`, id, osRelease, native)
	if err != nil {
		return Baseline{}, mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return Baseline{}, store.ErrNotFound
	}
	return s.GetBaseline(ctx, id)
}

// DeleteBaseline removes a baseline with its revisions and assignments.
func (s *Store) DeleteBaseline(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM baselines WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// AddRevision saves entries as the next revision number.
func (s *Store) AddRevision(ctx context.Context, id int64, entries []Entry, note, by string, deployment *int64) (Revision, error) {
	return s.AddRevisionApproval(ctx, id, entries, note, by, deployment, true)
}

// AddRevisionApproval saves the next revision; approved false leaves it
// waiting for ApproveRevision, and nothing uses it until then.
func (s *Store) AddRevisionApproval(ctx context.Context, id int64, entries []Entry, note, by string, deployment *int64, approved bool) (Revision, error) {
	raw, _ := json.Marshal(entries)
	var rev int
	err := s.DB.QueryRow(ctx, `
		INSERT INTO baseline_revisions (baseline_id, rev, entries, note, created_by, source_deployment_id, approved, approved_by, approved_at)
		SELECT b.id, COALESCE((SELECT max(rev) FROM baseline_revisions r WHERE r.baseline_id = b.id), 0) + 1,
			$2, $3, $4, $5, $6, CASE WHEN $6 THEN $4 ELSE '' END, CASE WHEN $6 THEN now() END
		FROM baselines b WHERE b.id = $1
		RETURNING rev`, id, raw, note, by, deployment, approved).Scan(&rev)
	if err != nil {
		return Revision{}, mapErr(err)
	}
	_, _ = s.DB.Exec(ctx, `UPDATE baselines SET updated_at = now() WHERE id = $1`, id)
	return s.GetRevision(ctx, id, rev)
}

func scanRevision(row pgx.Row) (Revision, error) {
	var r Revision
	var raw []byte
	if err := row.Scan(&r.BaselineID, &r.Rev, &raw, &r.Note, &r.CreatedBy, &r.SourceDeploymentID, &r.CreatedAt, &r.Approved, &r.ApprovedBy, &r.ApprovedAt); err != nil {
		return r, mapErr(err)
	}
	if err := json.Unmarshal(raw, &r.Entries); err != nil {
		return r, err
	}
	return r, nil
}

const revCols = `baseline_id, rev, entries, note, created_by, source_deployment_id, created_at, approved, approved_by, approved_at`

// GetRevision returns revision rev, or the newest approved one when rev is 0.
func (s *Store) GetRevision(ctx context.Context, id int64, rev int) (Revision, error) {
	if rev == 0 {
		return scanRevision(s.DB.QueryRow(ctx, `SELECT `+revCols+` FROM baseline_revisions
			WHERE baseline_id = $1 AND approved ORDER BY rev DESC LIMIT 1`, id))
	}
	return scanRevision(s.DB.QueryRow(ctx, `SELECT `+revCols+` FROM baseline_revisions
		WHERE baseline_id = $1 AND rev = $2`, id, rev))
}

// ApproveRevision lets a waiting revision be used. It returns store.ErrNotFound
// when the revision does not exist or is already approved.
func (s *Store) ApproveRevision(ctx context.Context, id int64, rev int, by string) error {
	tag, err := s.DB.Exec(ctx, `UPDATE baseline_revisions SET approved = true, approved_by = $3, approved_at = now()
		WHERE baseline_id = $1 AND rev = $2 AND NOT approved`, id, rev, by)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	_, _ = s.DB.Exec(ctx, `UPDATE baselines SET updated_at = now() WHERE id = $1`, id)
	return nil
}

// RejectRevision discards a revision that was never approved. Approved
// revisions are immutable and are never deleted.
func (s *Store) RejectRevision(ctx context.Context, id int64, rev int) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM baseline_revisions WHERE baseline_id = $1 AND rev = $2 AND NOT approved`, id, rev)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetPublishing sets the source group (nil clears it) and the approval switch.
func (s *Store) SetPublishing(ctx context.Context, id int64, group *int64, requireApproval bool) (Baseline, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE baselines SET source_group_id = $2, require_approval = $3, updated_at = now() WHERE id = $1`, id, group, requireApproval)
	if err != nil {
		return Baseline{}, mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return Baseline{}, store.ErrNotFound
	}
	return s.GetBaseline(ctx, id)
}

// SourcedFromGroups returns the standard baselines that publish from any of the groups.
func (s *Store) SourcedFromGroups(ctx context.Context, groupIDs []int64) ([]Baseline, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+baselineCols+` FROM baselines b
		WHERE b.kind = 'standard' AND b.source_group_id = ANY($1) ORDER BY b.name`, groupIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Baseline
	for rows.Next() {
		b, err := scanBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// --- tracking baselines ---

// ListSources returns the source servers of a tracking baseline.
func (s *Store) ListSources(ctx context.Context, id int64) ([]int64, error) {
	rows, err := s.DB.Query(ctx, `SELECT server_id FROM baseline_sources WHERE baseline_id = $1 ORDER BY server_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		out = append(out, sid)
	}
	return out, rows.Err()
}

// RemoveSource takes a server out of a tracking baseline's sources. There is
// deliberately no way to add one after creation.
func (s *Store) RemoveSource(ctx context.Context, id, server int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM baseline_sources WHERE baseline_id = $1 AND server_id = $2`, id, server)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// TrackingSources returns the tracking baselines with any of the servers as a source.
func (s *Store) TrackingSources(ctx context.Context, serverIDs []int64) ([]Baseline, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+baselineCols+` FROM baselines b
		WHERE b.kind = 'tracking' AND EXISTS (SELECT 1 FROM baseline_sources y WHERE y.baseline_id = b.id AND y.server_id = ANY($1))
		ORDER BY b.name`, serverIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Baseline
	for rows.Next() {
		b, err := scanBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// LastRevision returns the highest numbered revision, approved or not.
func (s *Store) LastRevision(ctx context.Context, id int64) (Revision, error) {
	return scanRevision(s.DB.QueryRow(ctx, `SELECT `+revCols+` FROM baseline_revisions
		WHERE baseline_id = $1 ORDER BY rev DESC LIMIT 1`, id))
}

// CarryCacheRefs keeps, for a new revision, the cached files of earlier
// revisions whose version it still names. Without it a version the
// repositories no longer offer would drop out of reach with the next revision.
func (s *Store) CarryCacheRefs(ctx context.Context, id int64, rev int, entries []Entry) error {
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT f.sha256, f.package, f.version, f.arch
		FROM baseline_cache_refs r JOIN baseline_cache_files f USING (sha256) WHERE r.baseline_id = $1`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	var files []CacheFile
	for rows.Next() {
		var f CacheFile
		if err := rows.Scan(&f.SHA256, &f.Package, &f.Version, &f.Arch); err != nil {
			return err
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, f := range namedFiles(files, entries) {
		if _, err := s.DB.Exec(ctx, `INSERT INTO baseline_cache_refs (baseline_id, rev, sha256)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id, rev, f.SHA256); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// ListRevisions returns a baseline's revisions, newest first.
func (s *Store) ListRevisions(ctx context.Context, id int64) ([]Revision, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+revCols+` FROM baseline_revisions WHERE baseline_id = $1 ORDER BY rev DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Revision{}
	for rows.Next() {
		r, err := scanRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- assignments ---

const asgCols = `id, baseline_id, group_id, server_id, pinned_rev, created_at`

// GetAssignment returns one assignment.
func (s *Store) GetAssignment(ctx context.Context, id int64) (Assignment, error) {
	return scanAssignment(s.DB.QueryRow(ctx, `SELECT `+asgCols+` FROM baseline_assignments WHERE id = $1`, id))
}

func scanAssignment(row pgx.Row) (Assignment, error) {
	var a Assignment
	err := row.Scan(&a.ID, &a.BaselineID, &a.GroupID, &a.ServerID, &a.PinnedRev, &a.CreatedAt)
	return a, mapErr(err)
}

func (s *Store) queryAssignments(ctx context.Context, where string, args ...any) ([]Assignment, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+asgCols+` FROM baseline_assignments `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Assignment{}
	for rows.Next() {
		a, err := scanAssignment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAssignments returns the assignments of a baseline.
func (s *Store) ListAssignments(ctx context.Context, baselineID int64) ([]Assignment, error) {
	return s.queryAssignments(ctx, `WHERE baseline_id = $1`, baselineID)
}

// ListTargetAssignments returns the assignments of a group or server.
func (s *Store) ListTargetAssignments(ctx context.Context, groupID, serverID *int64) ([]Assignment, error) {
	if groupID != nil {
		return s.queryAssignments(ctx, `WHERE group_id = $1`, *groupID)
	}
	return s.queryAssignments(ctx, `WHERE server_id = $1`, *serverID)
}

// PutAssignment adds an assignment or changes its pinned revision.
func (s *Store) PutAssignment(ctx context.Context, a Assignment) (Assignment, error) {
	if a.PinnedRev != nil {
		if _, err := s.GetRevision(ctx, a.BaselineID, *a.PinnedRev); err != nil {
			return Assignment{}, err
		}
	}
	idx := `(baseline_id, group_id) WHERE group_id IS NOT NULL`
	if a.ServerID != nil {
		idx = `(baseline_id, server_id) WHERE server_id IS NOT NULL`
	}
	return scanAssignment(s.DB.QueryRow(ctx, `
		INSERT INTO baseline_assignments (baseline_id, group_id, server_id, pinned_rev)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT `+idx+` DO UPDATE SET pinned_rev = EXCLUDED.pinned_rev
		RETURNING `+asgCols, a.BaselineID, a.GroupID, a.ServerID, a.PinnedRev))
}

// DeleteAssignment removes one assignment.
func (s *Store) DeleteAssignment(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM baseline_assignments WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ServerAssignments returns the assignments that reach a server: its own
// and those of its groups.
func (s *Store) ServerAssignments(ctx context.Context, serverID int64, groupIDs []int64) ([]Assignment, error) {
	return s.queryAssignments(ctx, `WHERE server_id = $1 OR group_id = ANY($2)`, serverID, groupIDs)
}

// --- holds ---

const holdCols = `id, group_id, server_id, name, version_glob, reason, native, created_by, created_at`

func scanHold(row pgx.Row) (Hold, error) {
	var h Hold
	err := row.Scan(&h.ID, &h.GroupID, &h.ServerID, &h.Name, &h.VersionGlob, &h.Reason, &h.Native, &h.CreatedBy, &h.CreatedAt)
	return h, mapErr(err)
}

func (s *Store) queryHolds(ctx context.Context, where string, args ...any) ([]Hold, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+holdCols+` FROM baseline_holds `+where+` ORDER BY name, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hold{}
	for rows.Next() {
		h, err := scanHold(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ListHolds returns the holds set directly on a group or a server.
func (s *Store) ListHolds(ctx context.Context, groupID, serverID *int64) ([]Hold, error) {
	if groupID != nil {
		return s.queryHolds(ctx, `WHERE group_id = $1`, *groupID)
	}
	return s.queryHolds(ctx, `WHERE server_id = $1`, *serverID)
}

// ServerHolds returns the holds that reach a server: its own and its groups'.
func (s *Store) ServerHolds(ctx context.Context, serverID int64, groupIDs []int64) ([]Hold, error) {
	return s.queryHolds(ctx, `WHERE server_id = $1 OR group_id = ANY($2)`, serverID, groupIDs)
}

// CreateHold adds a hold.
func (s *Store) CreateHold(ctx context.Context, h Hold) (Hold, error) {
	return scanHold(s.DB.QueryRow(ctx, `
		INSERT INTO baseline_holds (group_id, server_id, name, version_glob, reason, native, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+holdCols,
		h.GroupID, h.ServerID, h.Name, h.VersionGlob, h.Reason, h.Native, h.CreatedBy))
}

// GetHold returns one hold.
func (s *Store) GetHold(ctx context.Context, id int64) (Hold, error) {
	return scanHold(s.DB.QueryRow(ctx, `SELECT `+holdCols+` FROM baseline_holds WHERE id = $1`, id))
}

// NativeLock is a lock Patchwright has set in a server's package manager.
type NativeLock struct {
	ServerID  int64     `json:"server_id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Arch      string    `json:"arch,omitempty"`
	Version   string    `json:"version,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
}

// ListNativeLocks returns the locks recorded for a server.
func (s *Store) ListNativeLocks(ctx context.Context, serverID int64) ([]NativeLock, error) {
	rows, err := s.DB.Query(ctx, `SELECT server_id, kind, name, arch, version, applied_at FROM baseline_native_locks
		WHERE server_id = $1 ORDER BY kind, name, version`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NativeLock{}
	for rows.Next() {
		var l NativeLock
		if err := rows.Scan(&l.ServerID, &l.Kind, &l.Name, &l.Arch, &l.Version, &l.AppliedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// RecordNativeLocks adds the locks that were set and forgets the ones that were cleared.
func (s *Store) RecordNativeLocks(ctx context.Context, serverID int64, set, cleared []osdriver.LockItem) error {
	for _, it := range set {
		if _, err := s.DB.Exec(ctx, `INSERT INTO baseline_native_locks (server_id, kind, name, arch, version) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT DO NOTHING`, serverID, it.Kind, it.Name, it.Arch, it.Version); err != nil {
			return mapErr(err)
		}
	}
	for _, it := range cleared {
		if _, err := s.DB.Exec(ctx, `DELETE FROM baseline_native_locks WHERE server_id=$1 AND kind=$2 AND name=$3 AND arch=$4 AND version=$5`,
			serverID, it.Kind, it.Name, it.Arch, it.Version); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// DeleteHold removes a hold.
func (s *Store) DeleteHold(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM baseline_holds WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- deployment runs ---

// RunRecord is what a deployment decided for one server.
type RunRecord struct {
	DeploymentID int64          `json:"deployment_id"`
	ServerID     int64          `json:"server_id"`
	Revisions    map[string]int `json:"revisions"` // baseline name -> rev
	Decisions    []Decision     `json:"decisions"`
}

// SaveRun records (or replaces) a server's preflight report.
func (s *Store) SaveRun(ctx context.Context, r RunRecord) error {
	rev, _ := json.Marshal(r.Revisions)
	dec, _ := json.Marshal(r.Decisions)
	_, err := s.DB.Exec(ctx, `
		INSERT INTO baseline_runs (deployment_id, server_id, revisions, decisions) VALUES ($1, $2, $3, $4)
		ON CONFLICT (deployment_id, server_id) DO UPDATE SET revisions = $3, decisions = $4, created_at = now()`,
		r.DeploymentID, r.ServerID, rev, dec)
	return err
}

// ListRuns returns a deployment's reports.
func (s *Store) ListRuns(ctx context.Context, deploymentID int64) ([]RunRecord, error) {
	rows, err := s.DB.Query(ctx, `SELECT deployment_id, server_id, revisions, decisions FROM baseline_runs
		WHERE deployment_id = $1 ORDER BY server_id`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunRecord{}
	for rows.Next() {
		var r RunRecord
		var rev, dec []byte
		if err := rows.Scan(&r.DeploymentID, &r.ServerID, &rev, &dec); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rev, &r.Revisions)
		_ = json.Unmarshal(dec, &r.Decisions)
		out = append(out, r)
	}
	return out, rows.Err()
}
