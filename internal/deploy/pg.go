package deploy

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Migrations holds this package's goose migrations (numbered 00200+ so
// they sort after the core store's). The process entrypoint applies them
// together with the other packages' migrations.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// PG is the Postgres Repo and Locker.
type PG struct{ Pool *pgxpool.Pool }

// NewPG wraps a pool.
func NewPG(pool *pgxpool.Pool) *PG { return &PG{Pool: pool} }

var _ Repo = (*PG)(nil)
var _ Locker = (*PG)(nil)

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "23503") { // unique / foreign key
		return fmt.Errorf("%w: %s", ErrConflict, pe.Detail)
	}
	return err
}

// --- plans ---

const planCols = `id, name, spec, created_at, updated_at`

func scanPlan(row pgx.Row) (DeploymentPlan, error) {
	var p DeploymentPlan
	var id int64
	var name string
	var spec []byte
	var c, u time.Time
	if err := row.Scan(&id, &name, &spec, &c, &u); err != nil {
		return p, mapErr(err)
	}
	if err := json.Unmarshal(spec, &p); err != nil {
		return p, err
	}
	p.ID, p.Name, p.CreatedAt, p.UpdatedAt = id, name, c, u
	return p, nil
}

func (g *PG) ListPlans(ctx context.Context) ([]DeploymentPlan, error) {
	rows, err := g.Pool.Query(ctx, `SELECT `+planCols+` FROM deployment_plans ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeploymentPlan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (g *PG) GetPlan(ctx context.Context, id int64) (DeploymentPlan, error) {
	return scanPlan(g.Pool.QueryRow(ctx, `SELECT `+planCols+` FROM deployment_plans WHERE id=$1`, id))
}

func (g *PG) CreatePlan(ctx context.Context, p DeploymentPlan) (DeploymentPlan, error) {
	spec, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	return scanPlan(g.Pool.QueryRow(ctx,
		`INSERT INTO deployment_plans (name, spec) VALUES ($1, $2) RETURNING `+planCols, p.Name, spec))
}

func (g *PG) UpdatePlan(ctx context.Context, p DeploymentPlan) (DeploymentPlan, error) {
	spec, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	return scanPlan(g.Pool.QueryRow(ctx,
		`UPDATE deployment_plans SET name=$2, spec=$3, updated_at=now() WHERE id=$1 RETURNING `+planCols, p.ID, p.Name, spec))
}

func (g *PG) DeletePlan(ctx context.Context, id int64) error {
	tag, err := g.Pool.Exec(ctx, `DELETE FROM deployment_plans WHERE id=$1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --- validation scripts ---

const scriptSelect = `SELECT s.id, s.name, v.os_family, v.shell, v.script, v.timeout_sec, v.version, v.created_by, v.created_at,
	s.role, s.description, coalesce(s.builtin_key, '')
	FROM validation_scripts s JOIN validation_script_versions v ON v.script_id = s.id`

func scanScript(row pgx.Row) (ValidationScript, error) {
	var s ValidationScript
	err := row.Scan(&s.ID, &s.Name, &s.OSFamily, &s.Shell, &s.Script, &s.TimeoutSec, &s.Version, &s.CreatedBy, &s.CreatedAt,
		&s.Role, &s.Description, &s.BuiltinKey)
	s.Builtin = s.BuiltinKey != ""
	return s, mapErr(err)
}

func (g *PG) queryScripts(ctx context.Context, sql string, args ...any) ([]ValidationScript, error) {
	rows, err := g.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ValidationScript{}
	for rows.Next() {
		s, err := scanScript(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (g *PG) ListScripts(ctx context.Context) ([]ValidationScript, error) {
	return g.queryScripts(ctx, scriptSelect+` WHERE s.deleted_at IS NULL
		AND v.version = (SELECT max(version) FROM validation_script_versions WHERE script_id = s.id)
		ORDER BY s.name`)
}

func (g *PG) GetScript(ctx context.Context, id int64, version int) (ValidationScript, error) {
	if version > 0 {
		return scanScript(g.Pool.QueryRow(ctx, scriptSelect+` WHERE s.id=$1 AND v.version=$2`, id, version))
	}
	return scanScript(g.Pool.QueryRow(ctx, scriptSelect+` WHERE s.id=$1 AND s.deleted_at IS NULL
		ORDER BY v.version DESC LIMIT 1`, id))
}

func (g *PG) ListScriptVersions(ctx context.Context, id int64) ([]ValidationScript, error) {
	out, err := g.queryScripts(ctx, scriptSelect+` WHERE s.id=$1 AND s.deleted_at IS NULL ORDER BY v.version DESC`, id)
	if err == nil && len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, err
}

func (g *PG) CreateScript(ctx context.Context, s ValidationScript) (ValidationScript, error) {
	var out ValidationScript
	err := pgx.BeginFunc(ctx, g.Pool, func(tx pgx.Tx) error {
		var id int64
		if err := tx.QueryRow(ctx, `INSERT INTO validation_scripts (name, role, description, builtin_key) VALUES ($1, $2, $3, NULLIF($4, '')) RETURNING id`,
			s.Name, s.Role, s.Description, s.BuiltinKey).Scan(&id); err != nil {
			return mapErr(err)
		}
		s.ID = id
		var err error
		out, err = insertVersion(ctx, tx, s, 1)
		return err
	})
	return out, err
}

func insertVersion(ctx context.Context, tx pgx.Tx, s ValidationScript, version int) (ValidationScript, error) {
	err := tx.QueryRow(ctx, `INSERT INTO validation_script_versions
		(script_id, version, os_family, shell, script, timeout_sec, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`,
		s.ID, version, s.OSFamily, string(s.Shell), s.Script, s.TimeoutSec, s.CreatedBy).Scan(&s.CreatedAt)
	s.Version, s.Versions = version, nil
	return s, mapErr(err)
}

func (g *PG) AddScriptVersion(ctx context.Context, s ValidationScript) (ValidationScript, error) {
	var out ValidationScript
	err := pgx.BeginFunc(ctx, g.Pool, func(tx pgx.Tx) error {
		// Lock the script row so two concurrent edits can't both pick the
		// same next version number.
		var name string
		if err := tx.QueryRow(ctx, `SELECT name FROM validation_scripts WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, s.ID).Scan(&name); err != nil {
			return mapErr(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE validation_scripts SET name=coalesce(nullif($2, ''), name), role=$3, description=$4 WHERE id=$1`,
			s.ID, s.Name, s.Role, s.Description); err != nil {
			return mapErr(err)
		}
		if s.Name != "" {
			name = s.Name
		}
		s.Name = name
		var v int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version),0)+1 FROM validation_script_versions WHERE script_id=$1`, s.ID).Scan(&v); err != nil {
			return err
		}
		var err error
		out, err = insertVersion(ctx, tx, s, v)
		return err
	})
	return out, err
}

func (g *PG) UpsertBuiltinScript(ctx context.Context, s ValidationScript) error {
	return pgx.BeginFunc(ctx, g.Pool, func(tx pgx.Tx) error {
		// Two replicas starting together must not both insert version 1.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('patchwright-builtin-scripts'))`); err != nil {
			return err
		}
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM validation_scripts WHERE builtin_key=$1`, s.BuiltinKey).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `INSERT INTO validation_scripts (name, role, description, builtin_key) VALUES ($1,$2,$3,$4) RETURNING id`,
				s.Name, s.Role, s.Description, s.BuiltinKey).Scan(&id)
			if err != nil {
				return mapErr(err)
			}
			s.ID = id
			_, err = insertVersion(ctx, tx, s, 1)
			return err
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE validation_scripts SET name=$2, role=$3, description=$4, deleted_at=NULL WHERE id=$1`,
			id, s.Name, s.Role, s.Description); err != nil {
			return mapErr(err)
		}
		var v int
		var os, shell, script string
		var timeout int
		if err := tx.QueryRow(ctx, `SELECT version, os_family, shell, script, timeout_sec FROM validation_script_versions
			WHERE script_id=$1 ORDER BY version DESC LIMIT 1`, id).Scan(&v, &os, &shell, &script, &timeout); err != nil {
			return err
		}
		if os == s.OSFamily && shell == string(s.Shell) && script == s.Script && timeout == s.TimeoutSec {
			return nil
		}
		s.ID = id
		_, err = insertVersion(ctx, tx, s, v+1)
		return err
	})
}

func (g *PG) DeleteScript(ctx context.Context, id int64) error {
	tag, err := g.Pool.Exec(ctx, `UPDATE validation_scripts SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --- deployments ---

const depCols = `id, plan_id, plan, status, started_by, schedule_id, waves, prereqs, clusters, error, created_at, started_at, finished_at`

func scanDeployment(row pgx.Row) (Deployment, error) {
	var d Deployment
	var plan, waves, prereqs, clusters []byte
	err := row.Scan(&d.ID, &d.PlanID, &plan, &d.Status, &d.StartedBy, &d.ScheduleID, &waves, &prereqs, &clusters, &d.Error, &d.CreatedAt, &d.StartedAt, &d.FinishedAt)
	if err != nil {
		return d, mapErr(err)
	}
	if err := json.Unmarshal(plan, &d.Plan); err != nil {
		return d, err
	}
	if err := json.Unmarshal(waves, &d.Waves); err != nil {
		return d, err
	}
	if err := json.Unmarshal(clusters, &d.Clusters); err != nil {
		return d, err
	}
	return d, json.Unmarshal(prereqs, &d.Prereqs)
}

func (g *PG) CreateDeployment(ctx context.Context, d Deployment) (Deployment, error) {
	plan, _ := json.Marshal(d.Plan)
	waves, _ := json.Marshal(d.Waves)
	if d.Prereqs == nil {
		d.Prereqs = map[int64][]int64{}
	}
	prereqs, _ := json.Marshal(d.Prereqs)
	if d.Clusters == nil {
		d.Clusters = []ClusterPolicy{}
	}
	clusters, _ := json.Marshal(d.Clusters)
	servers := d.Servers
	err := pgx.BeginFunc(ctx, g.Pool, func(tx pgx.Tx) error {
		var err error
		d, err = scanDeployment(tx.QueryRow(ctx, `INSERT INTO deployments (plan_id, plan, status, started_by, schedule_id, waves, prereqs, clusters)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+depCols,
			d.PlanID, plan, d.Status, d.StartedBy, d.ScheduleID, waves, prereqs, clusters))
		if err != nil {
			return err
		}
		for i, s := range servers {
			if _, err := tx.Exec(ctx, `INSERT INTO deployment_servers (deployment_id, server_id, position, wave, stage)
				VALUES ($1,$2,$3,$4,$5)`, d.ID, s.ServerID, i, s.Wave, s.Stage); err != nil {
				return mapErr(err)
			}
			servers[i].UpdatedAt = d.CreatedAt
		}
		return nil
	})
	d.Servers = servers
	return d, err
}

func (g *PG) GetDeployment(ctx context.Context, id int64) (Deployment, error) {
	d, err := scanDeployment(g.Pool.QueryRow(ctx, `SELECT `+depCols+` FROM deployments WHERE id=$1`, id))
	if err != nil {
		return d, err
	}
	rows, err := g.Pool.Query(ctx, `SELECT server_id, stage, wave, snapshot_id, install_job_id, scan_job_id, reboot_job_id,
		rebooted, reverted, error, output, snapshot_note, captured, capture_output, updated_at, catchup_job_id FROM deployment_servers WHERE deployment_id=$1 ORDER BY position`, id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	d.Servers = []ServerRun{}
	for rows.Next() {
		var s ServerRun
		if err := rows.Scan(&s.ServerID, &s.Stage, &s.Wave, &s.SnapshotID, &s.InstallJobID, &s.ScanJobID, &s.RebootJobID,
			&s.Rebooted, &s.Reverted, &s.Error, &s.Output, &s.SnapshotNote, &s.Captured, &s.CaptureOutput, &s.UpdatedAt, &s.CatchUpJobID); err != nil {
			return d, err
		}
		d.Servers = append(d.Servers, s)
	}
	return d, rows.Err()
}

func (g *PG) listDeployments(ctx context.Context, sql string, args ...any) ([]Deployment, error) {
	rows, err := g.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Deployment{}
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (g *PG) ListDeployments(ctx context.Context, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 100
	}
	return g.listDeployments(ctx, `SELECT `+depCols+` FROM deployments ORDER BY id DESC LIMIT $1`, limit)
}

func (g *PG) ListActiveDeployments(ctx context.Context) ([]Deployment, error) {
	return g.listDeployments(ctx, `SELECT `+depCols+` FROM deployments
		WHERE status IN ('pending','running','cancelling') ORDER BY id`)
}

func (g *PG) SetDeploymentStatus(ctx context.Context, id int64, status DeploymentStatus, errMsg string, from ...DeploymentStatus) error {
	fromStr := make([]string, len(from))
	for i, f := range from {
		fromStr[i] = string(f)
	}
	tag, err := g.Pool.Exec(ctx, `UPDATE deployments SET status=$2, error=$3,
		started_at  = CASE WHEN $2 = 'running' THEN coalesce(started_at, now()) ELSE started_at END,
		finished_at = CASE WHEN $2 IN ('succeeded','incomplete','failed','cancelled') THEN now() ELSE finished_at END
		WHERE id=$1 AND (cardinality($4::text[]) = 0 OR status = ANY($4))`, id, string(status), errMsg, fromStr)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, err := g.GetDeployment(ctx, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

func (g *PG) SaveServerRun(ctx context.Context, deploymentID int64, r ServerRun) error {
	tag, err := g.Pool.Exec(ctx, `UPDATE deployment_servers SET stage=$3, snapshot_id=$4, install_job_id=$5, scan_job_id=$6,
		reboot_job_id=$7, rebooted=$8, reverted=$9, error=$10, output=$11, snapshot_note=$12, captured=$13, capture_output=$14, catchup_job_id=$15, updated_at=now()
		WHERE deployment_id=$1 AND server_id=$2`,
		deploymentID, r.ServerID, r.Stage, r.SnapshotID, r.InstallJobID, r.ScanJobID, r.RebootJobID, r.Rebooted, r.Reverted, r.Error, r.Output, r.SnapshotNote, r.Captured, r.CaptureOutput, r.CatchUpJobID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --- schedules ---

const schedCols = `id, plan_id, name, cron, tz, enabled, maintenance_window, target_group_ids, target_server_ids, next_run_at, last_run_at, last_deployment_id, created_at, updated_at`

func scanSchedule(row pgx.Row) (Schedule, error) {
	var s Schedule
	var win []byte
	err := row.Scan(&s.ID, &s.PlanID, &s.Name, &s.Cron, &s.TZ, &s.Enabled, &win, &s.TargetGroupIDs, &s.TargetServerIDs, &s.NextRunAt, &s.LastRunAt, &s.LastDeploymentID, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, mapErr(err)
	}
	if len(win) > 0 && string(win) != "null" {
		s.MaintenanceWindow = &TimeWindow{}
		err = json.Unmarshal(win, s.MaintenanceWindow)
	}
	return s, err
}

// nonNil keeps a nil slice from being stored as SQL NULL.
func nonNil(ids []int64) []int64 {
	if ids == nil {
		return []int64{}
	}
	return ids
}

func windowJSON(w *TimeWindow) []byte {
	if w == nil {
		return nil
	}
	b, _ := json.Marshal(w)
	return b
}

func (g *PG) ListSchedules(ctx context.Context) ([]Schedule, error) {
	rows, err := g.Pool.Query(ctx, `SELECT `+schedCols+` FROM deployment_schedules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		s, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (g *PG) GetSchedule(ctx context.Context, id int64) (Schedule, error) {
	return scanSchedule(g.Pool.QueryRow(ctx, `SELECT `+schedCols+` FROM deployment_schedules WHERE id=$1`, id))
}

func (g *PG) CreateSchedule(ctx context.Context, s Schedule) (Schedule, error) {
	out, err := scanSchedule(g.Pool.QueryRow(ctx, `INSERT INTO deployment_schedules (plan_id, name, cron, tz, enabled, maintenance_window, next_run_at, target_group_ids, target_server_ids)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+schedCols, s.PlanID, s.Name, s.Cron, s.TZ, s.Enabled, windowJSON(s.MaintenanceWindow), s.NextRunAt,
		nonNil(s.TargetGroupIDs), nonNil(s.TargetServerIDs)))
	if errors.Is(err, ErrConflict) {
		return out, ErrNotFound // FK violation: the plan doesn't exist
	}
	return out, err
}

func (g *PG) UpdateSchedule(ctx context.Context, s Schedule) (Schedule, error) {
	return scanSchedule(g.Pool.QueryRow(ctx, `UPDATE deployment_schedules SET plan_id=$2, name=$3, cron=$4, tz=$5, enabled=$6,
		maintenance_window=$7, next_run_at=$8, target_group_ids=$9, target_server_ids=$10, updated_at=now() WHERE id=$1 RETURNING `+schedCols,
		s.ID, s.PlanID, s.Name, s.Cron, s.TZ, s.Enabled, windowJSON(s.MaintenanceWindow), s.NextRunAt,
		nonNil(s.TargetGroupIDs), nonNil(s.TargetServerIDs)))
}

func (g *PG) DeleteSchedule(ctx context.Context, id int64) error {
	tag, err := g.Pool.Exec(ctx, `DELETE FROM deployment_schedules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (g *PG) MarkScheduleRun(ctx context.Context, id int64, ranAt time.Time, deploymentID *int64, next *time.Time) error {
	tag, err := g.Pool.Exec(ctx, `UPDATE deployment_schedules SET last_run_at=$2, last_deployment_id=coalesce($3, last_deployment_id), next_run_at=$4
		WHERE id=$1`, id, ranAt, deploymentID, next)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// --- advisory locks ---

// TryLock takes a session-level advisory lock on a dedicated pooled
// connection and keeps that connection out of the pool until unlock. A
// session lock (rather than a transaction lock) is needed because a
// deployment runs for hours; if this process dies the connection closes
// and Postgres releases the lock, which is what lets another replica
// resume.
func (g *PG) TryLock(ctx context.Context, key int64) (func(), bool, error) {
	conn, err := g.Pool.Acquire(ctx)
	if err != nil {
		return nil, false, err
	}
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
				// Can't be sure the lock is gone: drop the connection,
				// which releases it for certain.
				_ = conn.Conn().Close(ctx)
			}
			conn.Release()
		})
	}, true, nil
}

// --- script settings (params.go) ---

var _ ParamStore = (*PG)(nil)

// GetScriptParams returns the values set for one script on a group or server.
func (g *PG) GetScriptParams(ctx context.Context, scope string, scopeID, scriptID int64) (map[string]string, error) {
	var raw []byte
	err := g.Pool.QueryRow(ctx, `SELECT params FROM script_param_values WHERE scope=$1 AND scope_id=$2 AND script_id=$3`,
		scope, scopeID, scriptID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]string
	return m, json.Unmarshal(raw, &m)
}

// ListScriptParams returns every script's values on a group or server.
func (g *PG) ListScriptParams(ctx context.Context, scope string, scopeID int64) (map[int64]map[string]string, error) {
	rows, err := g.Pool.Query(ctx, `SELECT script_id, params FROM script_param_values WHERE scope=$1 AND scope_id=$2`, scope, scopeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string]string{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		out[id] = m
	}
	return out, rows.Err()
}

// SetScriptParams replaces the values; an empty map removes the row.
func (g *PG) SetScriptParams(ctx context.Context, scope string, scopeID, scriptID int64, values map[string]string) error {
	if len(values) == 0 {
		_, err := g.Pool.Exec(ctx, `DELETE FROM script_param_values WHERE scope=$1 AND scope_id=$2 AND script_id=$3`, scope, scopeID, scriptID)
		return err
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	_, err = g.Pool.Exec(ctx, `INSERT INTO script_param_values (scope, scope_id, script_id, params) VALUES ($1,$2,$3,$4)
		ON CONFLICT (scope, scope_id, script_id) DO UPDATE SET params = EXCLUDED.params, updated_at = now()`,
		scope, scopeID, scriptID, raw)
	return mapErr(err)
}
