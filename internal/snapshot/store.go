package snapshot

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

// Migrations holds this package's goose migrations (00300+). The binary
// runs them after the core store migrations because they reference the
// servers table.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// Status is a snapshot record's lifecycle state.
type Status string

const (
	StatusCreating  Status = "creating"  // provider call in progress
	StatusReady     Status = "ready"     // snapshot exists and can be reverted to
	StatusReverting Status = "reverting" // revert in progress
	StatusReverted  Status = "reverted"  // VM was reverted; snapshot still exists
	StatusDeleting  Status = "deleting"  // delete in progress
	StatusDeleted   Status = "deleted"   // gone from the provider; row kept for history
	StatusFailed    Status = "failed"    // creation failed (Ref may hold a partial snapshot)
)

// Record is one snapshot as stored in the snapshots table.
type Record struct {
	ID          int64        `json:"id"`
	ServerID    int64        `json:"server_id"` // 0 once the server was deleted
	ProviderID  int64        `json:"provider_id"`
	Label       string       `json:"label"`
	Status      Status       `json:"status"`
	Ref         *SnapshotRef `json:"ref"`
	Error       string       `json:"error"`
	RequestedBy string       `json:"requested_by"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
	RevertedAt  *time.Time   `json:"reverted_at"`
	DeletedAt   *time.Time   `json:"deleted_at"`
}

// ServerTarget maps a server to the provider that owns its VM, with the
// optional explicit ids described on Target.
type ServerTarget struct {
	ServerID      int64     `json:"server_id"`
	ProviderID    int64     `json:"provider_id"`
	VMID          string    `json:"vm_id"`
	VMName        string    `json:"vm_name"`
	InstanceUUID  string    `json:"instance_uuid"`
	Region        string    `json:"region"`
	ResourceGroup string    `json:"resource_group"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Store is the persistence contract for this package. Errors are
// store.ErrNotFound / store.ErrConflict so handlers can map them the same
// way as the core store's.
type Store interface {
	ListProviders(ctx context.Context) ([]ProviderConfig, error)
	GetProvider(ctx context.Context, id int64) (ProviderConfig, error)
	GetProviderSecret(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error)
	CreateProvider(ctx context.Context, p ProviderConfig, ciphertext, wrappedKey []byte) (ProviderConfig, error)
	UpdateProvider(ctx context.Context, p ProviderConfig) (ProviderConfig, error) // name, settings, retention
	UpdateProviderSecret(ctx context.Context, id int64, ciphertext, wrappedKey []byte) error
	DeleteProvider(ctx context.Context, id int64) error // ErrConflict while targets or live snapshots use it

	GetTarget(ctx context.Context, serverID int64) (ServerTarget, error)
	PutTarget(ctx context.Context, t ServerTarget) (ServerTarget, error)
	DeleteTarget(ctx context.Context, serverID int64) error

	// Snapshot policies (policy.go). Get* return store.ErrNotFound when no
	// row exists; ListGroupPolicies returns the rows of the given groups.
	GetServerPolicy(ctx context.Context, serverID int64) (ServerPolicy, error)
	PutServerPolicy(ctx context.Context, p ServerPolicy) (ServerPolicy, error)
	DeleteServerPolicy(ctx context.Context, serverID int64) error
	GetGroupPolicy(ctx context.Context, groupID int64) (GroupPolicy, error)
	PutGroupPolicy(ctx context.Context, p GroupPolicy) (GroupPolicy, error)
	DeleteGroupPolicy(ctx context.Context, groupID int64) error
	ListGroupPolicies(ctx context.Context, groupIDs []int64) ([]GroupPolicy, error)

	CreateSnapshot(ctx context.Context, r Record) (Record, error)
	GetSnapshot(ctx context.Context, id int64) (Record, error)
	ListSnapshots(ctx context.Context, serverID int64) ([]Record, error)
	// UpdateSnapshot writes status, ref, error, reverted_at and deleted_at.
	UpdateSnapshot(ctx context.Context, r Record) error
	// SetSnapshotStatus moves a record from one status to another only if
	// it is currently in from; it returns ErrConflict otherwise. This is
	// how two concurrent reverts/deletes of the same snapshot are stopped.
	SetSnapshotStatus(ctx context.Context, id int64, from []Status, to Status) error
	// ListExpiredSnapshots returns snapshots past their provider's
	// retention that still exist at the provider.
	ListExpiredSnapshots(ctx context.Context, now time.Time) ([]Record, error)
}

// DB is the subset of pgxpool.Pool / pgx.Conn / pgx.Tx the PG store uses.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PG implements Store with hand-written SQL (docs/decisions.md #4).
type PG struct{ DB DB }

// NewPG returns a PG store using db (normally a *pgxpool.Pool).
func NewPG(db DB) *PG { return &PG{DB: db} }

var _ Store = (*PG)(nil)

// mapErr turns pgx errors into the shared sentinels.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505", "23503": // unique violation, foreign key violation
			return errors.Join(store.ErrConflict, err)
		}
	}
	return err
}

const providerCols = `id, name, kind, settings, retention_hours, secret_ciphertext IS NOT NULL, created_at, updated_at`

func scanProvider(row pgx.Row) (ProviderConfig, error) {
	var p ProviderConfig
	var settings []byte
	err := row.Scan(&p.ID, &p.Name, &p.Kind, &settings, &p.RetentionHours, &p.HasSecret, &p.CreatedAt, &p.UpdatedAt)
	p.Settings = json.RawMessage(settings)
	return p, mapErr(err)
}

func settingsJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return []byte("{}")
	}
	return raw
}

func (s *PG) ListProviders(ctx context.Context) ([]ProviderConfig, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+providerCols+` FROM snapshot_providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProviderConfig{}
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PG) GetProvider(ctx context.Context, id int64) (ProviderConfig, error) {
	return scanProvider(s.DB.QueryRow(ctx, `SELECT `+providerCols+` FROM snapshot_providers WHERE id = $1`, id))
}

func (s *PG) GetProviderSecret(ctx context.Context, id int64) ([]byte, []byte, error) {
	var ct, wk []byte
	err := s.DB.QueryRow(ctx, `SELECT secret_ciphertext, secret_wrapped_key FROM snapshot_providers WHERE id = $1`, id).Scan(&ct, &wk)
	return ct, wk, mapErr(err)
}

func (s *PG) CreateProvider(ctx context.Context, p ProviderConfig, ct, wk []byte) (ProviderConfig, error) {
	return scanProvider(s.DB.QueryRow(ctx, `
		INSERT INTO snapshot_providers (name, kind, settings, retention_hours, secret_ciphertext, secret_wrapped_key)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING `+providerCols,
		p.Name, p.Kind, settingsJSON(p.Settings), p.RetentionHours, nilIfEmpty(ct), nilIfEmpty(wk)))
}

func (s *PG) UpdateProvider(ctx context.Context, p ProviderConfig) (ProviderConfig, error) {
	return scanProvider(s.DB.QueryRow(ctx, `
		UPDATE snapshot_providers SET name = $2, settings = $3, retention_hours = $4, updated_at = now()
		WHERE id = $1
		RETURNING `+providerCols,
		p.ID, p.Name, settingsJSON(p.Settings), p.RetentionHours))
}

func (s *PG) UpdateProviderSecret(ctx context.Context, id int64, ct, wk []byte) error {
	tag, err := s.DB.Exec(ctx, `UPDATE snapshot_providers SET secret_ciphertext = $2, secret_wrapped_key = $3, updated_at = now() WHERE id = $1`,
		id, nilIfEmpty(ct), nilIfEmpty(wk))
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteProvider removes history rows of already-deleted snapshots first;
// any remaining reference (a target or a live snapshot) makes the foreign
// key fail, which we report as ErrConflict. Both statements run in one
// statement via a CTE so no transaction plumbing is needed.
func (s *PG) DeleteProvider(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `
		WITH gone AS (DELETE FROM snapshots WHERE provider_id = $1 AND status = 'deleted')
		DELETE FROM snapshot_providers WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

const targetCols = `server_id, provider_id, vm_id, vm_name, instance_uuid, region, resource_group, updated_at`

func scanTarget(row pgx.Row) (ServerTarget, error) {
	var t ServerTarget
	err := row.Scan(&t.ServerID, &t.ProviderID, &t.VMID, &t.VMName, &t.InstanceUUID, &t.Region, &t.ResourceGroup, &t.UpdatedAt)
	return t, mapErr(err)
}

func (s *PG) GetTarget(ctx context.Context, serverID int64) (ServerTarget, error) {
	return scanTarget(s.DB.QueryRow(ctx, `SELECT `+targetCols+` FROM server_snapshot_targets WHERE server_id = $1`, serverID))
}

func (s *PG) PutTarget(ctx context.Context, t ServerTarget) (ServerTarget, error) {
	return scanTarget(s.DB.QueryRow(ctx, `
		INSERT INTO server_snapshot_targets (server_id, provider_id, vm_id, vm_name, instance_uuid, region, resource_group)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (server_id) DO UPDATE SET
			provider_id = EXCLUDED.provider_id, vm_id = EXCLUDED.vm_id, vm_name = EXCLUDED.vm_name,
			instance_uuid = EXCLUDED.instance_uuid, region = EXCLUDED.region,
			resource_group = EXCLUDED.resource_group, updated_at = now()
		RETURNING `+targetCols,
		t.ServerID, t.ProviderID, t.VMID, t.VMName, t.InstanceUUID, t.Region, t.ResourceGroup))
}

func (s *PG) DeleteTarget(ctx context.Context, serverID int64) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM server_snapshot_targets WHERE server_id = $1`, serverID)
	return mapErr(err)
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (s *PG) GetServerPolicy(ctx context.Context, serverID int64) (ServerPolicy, error) {
	var p ServerPolicy
	var prov *int64
	err := s.DB.QueryRow(ctx, `SELECT server_id, mode, provider_id, method, updated_at FROM server_snapshot_policy WHERE server_id = $1`, serverID).
		Scan(&p.ServerID, &p.Mode, &prov, &p.Method, &p.UpdatedAt)
	if prov != nil {
		p.ProviderID = *prov
	}
	return p, mapErr(err)
}

func (s *PG) PutServerPolicy(ctx context.Context, p ServerPolicy) (ServerPolicy, error) {
	_, err := s.DB.Exec(ctx, `
		INSERT INTO server_snapshot_policy (server_id, mode, provider_id, method) VALUES ($1, $2, $3, $4)
		ON CONFLICT (server_id) DO UPDATE SET mode = EXCLUDED.mode, provider_id = EXCLUDED.provider_id,
			method = EXCLUDED.method, updated_at = now()`, p.ServerID, p.Mode, nullID(p.ProviderID), p.Method)
	if err != nil {
		return p, mapErr(err)
	}
	return s.GetServerPolicy(ctx, p.ServerID)
}

func (s *PG) DeleteServerPolicy(ctx context.Context, serverID int64) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM server_snapshot_policy WHERE server_id = $1`, serverID)
	return mapErr(err)
}

func (s *PG) GetGroupPolicy(ctx context.Context, groupID int64) (GroupPolicy, error) {
	var p GroupPolicy
	var prov *int64
	err := s.DB.QueryRow(ctx, `SELECT group_id, mode, provider_id, method, updated_at FROM group_snapshot_policy WHERE group_id = $1`, groupID).
		Scan(&p.GroupID, &p.Mode, &prov, &p.Method, &p.UpdatedAt)
	if prov != nil {
		p.ProviderID = *prov
	}
	return p, mapErr(err)
}

func (s *PG) PutGroupPolicy(ctx context.Context, p GroupPolicy) (GroupPolicy, error) {
	_, err := s.DB.Exec(ctx, `
		INSERT INTO group_snapshot_policy (group_id, mode, provider_id, method) VALUES ($1, $2, $3, $4)
		ON CONFLICT (group_id) DO UPDATE SET mode = EXCLUDED.mode, provider_id = EXCLUDED.provider_id,
			method = EXCLUDED.method, updated_at = now()`, p.GroupID, p.Mode, nullID(p.ProviderID), p.Method)
	if err != nil {
		return p, mapErr(err)
	}
	return s.GetGroupPolicy(ctx, p.GroupID)
}

func (s *PG) DeleteGroupPolicy(ctx context.Context, groupID int64) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM group_snapshot_policy WHERE group_id = $1`, groupID)
	return mapErr(err)
}

func (s *PG) ListGroupPolicies(ctx context.Context, groupIDs []int64) ([]GroupPolicy, error) {
	if len(groupIDs) == 0 {
		return nil, nil
	}
	rows, err := s.DB.Query(ctx, `SELECT group_id, mode, provider_id, method, updated_at FROM group_snapshot_policy WHERE group_id = ANY($1)`, groupIDs)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []GroupPolicy
	for rows.Next() {
		var p GroupPolicy
		var prov *int64
		if err := rows.Scan(&p.GroupID, &p.Mode, &prov, &p.Method, &p.UpdatedAt); err != nil {
			return nil, err
		}
		if prov != nil {
			p.ProviderID = *prov
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const snapCols = `id, COALESCE(server_id, 0), provider_id, label, status, ref, error, requested_by, created_at, updated_at, reverted_at, deleted_at`

func scanSnap(row pgx.Row) (Record, error) {
	var r Record
	var ref []byte
	err := row.Scan(&r.ID, &r.ServerID, &r.ProviderID, &r.Label, &r.Status, &ref, &r.Error, &r.RequestedBy,
		&r.CreatedAt, &r.UpdatedAt, &r.RevertedAt, &r.DeletedAt)
	if err != nil {
		return r, mapErr(err)
	}
	if len(ref) > 0 && string(ref) != "null" {
		r.Ref = new(SnapshotRef)
		if err := json.Unmarshal(ref, r.Ref); err != nil {
			return r, err
		}
	}
	return r, nil
}

func refJSON(r *SnapshotRef) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	return json.Marshal(r)
}

func (s *PG) CreateSnapshot(ctx context.Context, r Record) (Record, error) {
	ref, err := refJSON(r.Ref)
	if err != nil {
		return r, err
	}
	return scanSnap(s.DB.QueryRow(ctx, `
		INSERT INTO snapshots (server_id, provider_id, label, status, ref, error, requested_by)
		VALUES (NULLIF($1, 0), $2, $3, $4, $5, $6, $7)
		RETURNING `+snapCols,
		r.ServerID, r.ProviderID, r.Label, r.Status, ref, r.Error, r.RequestedBy))
}

func (s *PG) GetSnapshot(ctx context.Context, id int64) (Record, error) {
	return scanSnap(s.DB.QueryRow(ctx, `SELECT `+snapCols+` FROM snapshots WHERE id = $1`, id))
}

func (s *PG) querySnaps(ctx context.Context, sql string, args ...any) ([]Record, error) {
	rows, err := s.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Record{}
	for rows.Next() {
		r, err := scanSnap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PG) ListSnapshots(ctx context.Context, serverID int64) ([]Record, error) {
	return s.querySnaps(ctx, `SELECT `+snapCols+` FROM snapshots WHERE server_id = $1 ORDER BY created_at DESC, id DESC`, serverID)
}

func (s *PG) UpdateSnapshot(ctx context.Context, r Record) error {
	ref, err := refJSON(r.Ref)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `
		UPDATE snapshots SET status = $2, ref = $3, error = $4, reverted_at = $5, deleted_at = $6, updated_at = now()
		WHERE id = $1`, r.ID, r.Status, ref, r.Error, r.RevertedAt, r.DeletedAt)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *PG) SetSnapshotStatus(ctx context.Context, id int64, from []Status, to Status) error {
	fs := make([]string, len(from))
	for i, f := range from {
		fs[i] = string(f)
	}
	tag, err := s.DB.Exec(ctx, `UPDATE snapshots SET status = $3, updated_at = now() WHERE id = $1 AND status = ANY($2)`, id, fs, to)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetSnapshot(ctx, id); err != nil {
			return err
		}
		return store.ErrConflict
	}
	return nil
}

// ListExpiredSnapshots compares against the provider's *current*
// retention, so shortening retention takes effect on existing snapshots.
func (s *PG) ListExpiredSnapshots(ctx context.Context, now time.Time) ([]Record, error) {
	return s.querySnaps(ctx, `
		SELECT `+snapColsJoined+`
		FROM snapshots s JOIN snapshot_providers p ON p.id = s.provider_id
		WHERE p.retention_hours > 0
		  AND s.ref IS NOT NULL
		  AND s.status IN ('ready', 'reverted', 'failed')
		  AND s.created_at < $1::timestamptz - make_interval(hours => p.retention_hours)
		ORDER BY s.created_at`, now)
}

// snapColsJoined is snapCols qualified with the "s" alias for joins.
const snapColsJoined = `s.id, COALESCE(s.server_id, 0), s.provider_id, s.label, s.status, s.ref, s.error, s.requested_by, s.created_at, s.updated_at, s.reverted_at, s.deleted_at`

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}
