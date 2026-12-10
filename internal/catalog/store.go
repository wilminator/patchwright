// Package catalog detects third-party applications (Chrome, Java, 7-Zip,
// ...) on managed servers and tells whether a newer version exists.
//
// The moving parts:
//
//   - AppDefinition rows (built-in YAML seeded by SeedBuiltins, plus admin
//     definitions) say how to detect an app and where to learn its latest
//     version.
//   - Detector runs detection scripts over a transport.Transport.
//   - Fetcher/LatestService look up the newest version on the internet,
//     cached in Postgres.
//   - RunAppCheck is the JobAppCheck executor that ties them together and
//     stores one model.AppStatus per detected app.
//   - API exposes it all under /api/v1.
//
// See docs/third-party-apps.md for the admin-facing guide.
package catalog

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (00100+). The
// integrator runs them with their own goose version table so they never
// collide with core migrations.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// DB is the subset of pgx we use. *pgxpool.Pool, *pgx.Conn and pgx.Tx all
// satisfy it, so callers can pass a pool or run inside a transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Store is the catalog's hand-written SQL (docs/decisions.md #4).
type Store struct{ DB DB }

// NewStore returns a Store over db.
func NewStore(db DB) *Store { return &Store{DB: db} }

const appCols = `id, key, name, built_in, enabled, os_family, detect_kind, detect_target,
	version_regex, latest_kind, latest_source, latest_expr, latest_manual, artifact_name, created_at`

func scanApp(row pgx.Row) (model.AppDefinition, error) {
	var a model.AppDefinition
	err := row.Scan(&a.ID, &a.Key, &a.Name, &a.BuiltIn, &a.Enabled, &a.OSFamily, &a.DetectKind,
		&a.DetectTarget, &a.VersionRegex, &a.LatestKind, &a.LatestSource, &a.LatestExpr,
		&a.LatestManual, &a.ArtifactName, &a.CreatedAt)
	return a, mapErr(err)
}

// mapErr turns pgx errors into the store package's sentinels so HTTP code
// can use errors.Is(err, store.ErrNotFound) for every package alike.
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

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }

// AppFilter narrows ListApps. Empty fields match everything.
type AppFilter struct {
	OSFamily    string
	EnabledOnly bool
}

// ListApps returns definitions ordered by name.
func (s *Store) ListApps(ctx context.Context, f AppFilter) ([]model.AppDefinition, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+appCols+` FROM app_definitions
		WHERE ($1 = '' OR os_family = $1) AND (NOT $2 OR enabled)
		ORDER BY name, id`, f.OSFamily, f.EnabledOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AppDefinition{}
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetApp returns one definition or store.ErrNotFound.
func (s *Store) GetApp(ctx context.Context, id int64) (model.AppDefinition, error) {
	return scanApp(s.DB.QueryRow(ctx, `SELECT `+appCols+` FROM app_definitions WHERE id = $1`, id))
}

// CreateApp inserts a definition. Duplicate key -> store.ErrConflict.
func (s *Store) CreateApp(ctx context.Context, a model.AppDefinition) (model.AppDefinition, error) {
	return scanApp(s.DB.QueryRow(ctx, `INSERT INTO app_definitions
		(key, name, built_in, enabled, os_family, detect_kind, detect_target, version_regex,
		 latest_kind, latest_source, latest_expr, latest_manual, artifact_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING `+appCols,
		a.Key, a.Name, a.BuiltIn, a.Enabled, a.OSFamily, a.DetectKind, a.DetectTarget, a.VersionRegex,
		a.LatestKind, a.LatestSource, a.LatestExpr, a.LatestManual, a.ArtifactName))
}

// UpdateApp replaces every editable field (not key, built_in, created_at)
// and drops the cached latest version, since the source may have changed.
func (s *Store) UpdateApp(ctx context.Context, a model.AppDefinition) (model.AppDefinition, error) {
	out, err := scanApp(s.DB.QueryRow(ctx, `UPDATE app_definitions SET
		name=$2, enabled=$3, os_family=$4, detect_kind=$5, detect_target=$6, version_regex=$7,
		latest_kind=$8, latest_source=$9, latest_expr=$10, latest_manual=$11, artifact_name=$12
		WHERE id = $1 RETURNING `+appCols,
		a.ID, a.Name, a.Enabled, a.OSFamily, a.DetectKind, a.DetectTarget, a.VersionRegex,
		a.LatestKind, a.LatestSource, a.LatestExpr, a.LatestManual, a.ArtifactName))
	if err != nil {
		return out, err
	}
	_, err = s.DB.Exec(ctx, `DELETE FROM app_latest_cache WHERE app_id = $1`, a.ID)
	return out, err
}

// DeleteApp removes a definition (statuses and cache cascade).
func (s *Store) DeleteApp(ctx context.Context, id int64) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM app_definitions WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// UpsertBuiltin inserts or refreshes a built-in definition by key. The
// admin's choice of `enabled` survives upgrades; everything else follows
// the shipped YAML so fixes to built-ins reach existing installs. If an
// admin already created a custom definition with the same key, it is left
// alone (built_in = false rows are never overwritten).
func (s *Store) UpsertBuiltin(ctx context.Context, a model.AppDefinition) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO app_definitions
		(key, name, built_in, enabled, os_family, detect_kind, detect_target, version_regex,
		 latest_kind, latest_source, latest_expr, latest_manual, artifact_name)
		VALUES ($1,$2,true,$3,$4,$5,$6,$7,$8,$9,$10,$11,'')
		ON CONFLICT (key) DO UPDATE SET
		  name=EXCLUDED.name, os_family=EXCLUDED.os_family, detect_kind=EXCLUDED.detect_kind,
		  detect_target=EXCLUDED.detect_target, version_regex=EXCLUDED.version_regex,
		  latest_kind=EXCLUDED.latest_kind, latest_source=EXCLUDED.latest_source,
		  latest_expr=EXCLUDED.latest_expr, latest_manual=EXCLUDED.latest_manual
		WHERE app_definitions.built_in`,
		a.Key, a.Name, a.Enabled, a.OSFamily, a.DetectKind, a.DetectTarget, a.VersionRegex,
		a.LatestKind, a.LatestSource, a.LatestExpr, a.LatestManual)
	return mapErr(err)
}

// ReplaceStatuses stores the result of one app check: the server's old
// rows are replaced, so an uninstalled app disappears from the list.
func (s *Store) ReplaceStatuses(ctx context.Context, serverID int64, sts []model.AppStatus) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if _, err := tx.Exec(ctx, `DELETE FROM app_statuses WHERE server_id = $1`, serverID); err != nil {
		return err
	}
	for _, st := range sts {
		if _, err := tx.Exec(ctx, `INSERT INTO app_statuses
			(server_id, app_id, installed_version, latest_version, update_available, checked_at)
			VALUES ($1,$2,$3,$4,$5,now())`,
			serverID, st.AppID, st.InstalledVersion, st.LatestVersion, st.UpdateAvailable); err != nil {
			return mapErr(err)
		}
	}
	err = tx.Commit(ctx)
	return mapErr(err)
}

// ListStatuses returns a server's detected apps, by app name.
func (s *Store) ListStatuses(ctx context.Context, serverID int64) ([]model.AppStatus, error) {
	rows, err := s.DB.Query(ctx, `SELECT st.server_id, st.app_id, d.key, st.installed_version,
		st.latest_version, st.update_available, st.checked_at
		FROM app_statuses st JOIN app_definitions d ON d.id = st.app_id
		WHERE st.server_id = $1 ORDER BY d.name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AppStatus{}
	for rows.Next() {
		var st model.AppStatus
		if err := rows.Scan(&st.ServerID, &st.AppID, &st.AppKey, &st.InstalledVersion,
			&st.LatestVersion, &st.UpdateAvailable, &st.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// DeleteServer removes catalog data for a deleted server. The integrator
// should call it from the server delete path (there is no FK to servers).
func (s *Store) DeleteServer(ctx context.Context, serverID int64) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM app_statuses WHERE server_id = $1`, serverID)
	return err
}

// GetLatestCache returns the cached lookup or store.ErrNotFound.
func (s *Store) GetLatestCache(ctx context.Context, appID int64) (LatestInfo, error) {
	i := LatestInfo{AppID: appID}
	err := s.DB.QueryRow(ctx, `SELECT version, error, fetched_at FROM app_latest_cache WHERE app_id = $1`,
		appID).Scan(&i.Version, &i.Error, &i.FetchedAt)
	return i, mapErr(err)
}

// PutLatestCache stores a lookup result.
func (s *Store) PutLatestCache(ctx context.Context, i LatestInfo) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO app_latest_cache (app_id, version, error, fetched_at)
		VALUES ($1,$2,$3,$4) ON CONFLICT (app_id) DO UPDATE
		SET version = EXCLUDED.version, error = EXCLUDED.error, fetched_at = EXCLUDED.fetched_at`,
		i.AppID, i.Version, i.Error, i.FetchedAt)
	return mapErr(err)
}
