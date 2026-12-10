// Package artifacts lets admins upload update packages (MSI, EXE, MSU,
// .deb, .rpm, script bundles) with a name and version, and deploy them to
// servers as JobDeployArtifact jobs.
//
// Pieces:
//
//   - Storage (LocalDir by default) holds the bytes; Postgres holds the
//     metadata (model.Artifact) and what is deployed where.
//   - API serves /api/v1/artifacts and the per-server endpoints.
//   - Deployer.RunDeploy is the job executor: copy, verify SHA-256 on the
//     server, run the install command, record the deployed version.
package artifacts

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (00110+), run by the
// integrator with a separate goose version table.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// DB is the subset of pgx we use; *pgxpool.Pool, *pgx.Conn and pgx.Tx all
// satisfy it.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store is the artifacts SQL.
type Store struct{ DB DB }

// NewStore returns a Store over db.
func NewStore(db DB) *Store { return &Store{DB: db} }

// Deployment records the version of an artifact (by name) most recently
// deployed successfully to a server.
type Deployment struct {
	ServerID   int64     `json:"server_id"`
	Name       string    `json:"name"`
	ArtifactID *int64    `json:"artifact_id"` // nil once that artifact is deleted
	Version    string    `json:"version"`
	DeployedAt time.Time `json:"deployed_at"`
}

const cols = `id, name, version, os_family, file_name, sha256, size, install_command, notes, uploaded_by, created_at`

func scanArtifact(row pgx.Row) (model.Artifact, error) {
	var a model.Artifact
	err := row.Scan(&a.ID, &a.Name, &a.Version, &a.OSFamily, &a.FileName, &a.SHA256, &a.Size,
		&a.InstallCommand, &a.Notes, &a.UploadedBy, &a.CreatedAt)
	return a, mapErr(err)
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return fmt.Errorf("%w: %s", store.ErrConflict, pg.Detail)
	}
	return err
}

// Create inserts artifact metadata pointing at storageKey. A duplicate
// name+version returns store.ErrConflict: versions are immutable, so a
// fixed build must get a new version number.
func (s *Store) Create(ctx context.Context, a model.Artifact, storageKey string) (model.Artifact, error) {
	return scanArtifact(s.DB.QueryRow(ctx, `INSERT INTO artifacts
		(name, version, os_family, file_name, sha256, size, storage_key, install_command, notes, uploaded_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+cols,
		a.Name, a.Version, a.OSFamily, a.FileName, a.SHA256, a.Size, storageKey, a.InstallCommand, a.Notes, a.UploadedBy))
}

// Exists reports whether name+version is taken (used to reject a duplicate
// upload before streaming the file).
func (s *Store) Exists(ctx context.Context, name, version string) (bool, error) {
	var ok bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM artifacts WHERE name=$1 AND version=$2)`, name, version).Scan(&ok)
	return ok, err
}

// Get returns one artifact and its storage key.
func (s *Store) Get(ctx context.Context, id int64) (model.Artifact, string, error) {
	var key string
	var a model.Artifact
	err := s.DB.QueryRow(ctx, `SELECT `+cols+`, storage_key FROM artifacts WHERE id = $1`, id).Scan(
		&a.ID, &a.Name, &a.Version, &a.OSFamily, &a.FileName, &a.SHA256, &a.Size,
		&a.InstallCommand, &a.Notes, &a.UploadedBy, &a.CreatedAt, &key)
	return a, key, mapErr(err)
}

// List returns all artifacts ordered by name, newest upload first.
func (s *Store) List(ctx context.Context) ([]model.Artifact, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+cols+` FROM artifacts ORDER BY name, created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Artifact{}
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Delete removes the metadata and returns the storage key so the caller
// can delete the bytes.
func (s *Store) Delete(ctx context.Context, id int64) (string, error) {
	var key string
	err := s.DB.QueryRow(ctx, `DELETE FROM artifacts WHERE id = $1 RETURNING storage_key`, id).Scan(&key)
	return key, mapErr(err)
}

// RecordDeployment upserts the deployed version of a.Name on serverID.
func (s *Store) RecordDeployment(ctx context.Context, serverID int64, a model.Artifact) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO artifact_deployments (server_id, name, artifact_id, version, deployed_at)
		VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (server_id, name) DO UPDATE SET artifact_id = EXCLUDED.artifact_id,
		  version = EXCLUDED.version, deployed_at = EXCLUDED.deployed_at`,
		serverID, a.Name, a.ID, a.Version)
	return mapErr(err)
}

// ListDeployments returns what is deployed on a server, by name.
func (s *Store) ListDeployments(ctx context.Context, serverID int64) ([]Deployment, error) {
	rows, err := s.DB.Query(ctx, `SELECT server_id, name, artifact_id, version, deployed_at
		FROM artifact_deployments WHERE server_id = $1 ORDER BY name`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Deployment{}
	for rows.Next() {
		var d Deployment
		if err := rows.Scan(&d.ServerID, &d.Name, &d.ArtifactID, &d.Version, &d.DeployedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteServer removes deployment records for a deleted server (no FK).
func (s *Store) DeleteServer(ctx context.Context, serverID int64) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM artifact_deployments WHERE server_id = $1`, serverID)
	return err
}
