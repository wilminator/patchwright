// Package winupdate decides where Windows servers get their updates from,
// and lets admins pull a specific update out of the Microsoft Update
// Catalog into an uploaded artifact for manual deployment.
//
// Update source (docs/windows-update-source.md):
//
//   - Every server and group has a setting, model.UpdateSource, that
//     defaults to "inherit". model.ResolveUpdateSource turns the server's
//     setting and its groups' settings into the source a job uses.
//   - Service implements jobs.WindowsUpdatePolicy: the scan and install
//     jobs ask it for the source and report what they detected on the
//     device (WSUS policy, registered services).
//
// Catalog import (docs/windows-update-source.md#manual-injection):
//
//   - mucatalog is the client for catalog.update.microsoft.com.
//   - Importer downloads a chosen file in the background, verifies its
//     hash, and stores it as an artifact, so the existing artifact deploy
//     job can push it to servers.
package winupdate

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (00600+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_winupdate_version"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store is the SQL for settings and imports.
type Store struct{ DB DB }

// ServerSetting is a server's setting plus what its last scan detected.
type ServerSetting struct {
	ServerID   int64                         `json:"server_id"`
	Source     model.UpdateSource            `json:"source"`
	Detected   *osdriver.WindowsUpdateSource `json:"detected"`
	DetectedAt *time.Time                    `json:"detected_at"`
}

// GetServer returns a server's setting; a server without a row has the
// default (inherit, nothing detected).
func (s *Store) GetServer(ctx context.Context, serverID int64) (ServerSetting, error) {
	out := ServerSetting{ServerID: serverID, Source: model.UpdateSourceInherit}
	var detected []byte
	err := s.DB.QueryRow(ctx, `SELECT source, detected, detected_at
		FROM windows_update_server_settings WHERE server_id = $1`, serverID).
		Scan(&out.Source, &detected, &out.DetectedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if len(detected) > 0 {
		var d osdriver.WindowsUpdateSource
		if err := json.Unmarshal(detected, &d); err == nil {
			out.Detected = &d
		}
	}
	return out, nil
}

// SetServerSource stores a server's setting. An unknown server is
// store.ErrNotFound (foreign key).
func (s *Store) SetServerSource(ctx context.Context, serverID int64, src model.UpdateSource) error {
	if !src.Valid() {
		return fmt.Errorf("invalid update source %q", src)
	}
	_, err := s.DB.Exec(ctx, `
		INSERT INTO windows_update_server_settings (server_id, source) VALUES ($1, $2)
		ON CONFLICT (server_id) DO UPDATE SET source = EXCLUDED.source, updated_at = now()`,
		serverID, string(src))
	return mapFK(err)
}

// RecordDetected saves what a scan found on the device.
func (s *Store) RecordDetected(ctx context.Context, serverID int64, d osdriver.WindowsUpdateSource) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, `
		INSERT INTO windows_update_server_settings (server_id, detected, detected_at) VALUES ($1, $2, now())
		ON CONFLICT (server_id) DO UPDATE SET detected = EXCLUDED.detected, detected_at = now()`,
		serverID, b)
	return mapFK(err)
}

// GroupSetting is one group's setting.
type GroupSetting struct {
	GroupID int64              `json:"group_id"`
	Name    string             `json:"name"`
	Source  model.UpdateSource `json:"source"`
}

// ListGroups returns every group with its setting (inherit when unset),
// ordered by name.
func (s *Store) ListGroups(ctx context.Context) ([]GroupSetting, error) {
	rows, err := s.DB.Query(ctx, `
		SELECT g.id, g.name, COALESCE(w.source, 'inherit')
		FROM groups g LEFT JOIN windows_update_group_settings w ON w.group_id = g.id
		ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (GroupSetting, error) {
		var g GroupSetting
		err := r.Scan(&g.GroupID, &g.Name, &g.Source)
		return g, err
	})
}

// GetGroup returns one group's setting, or store.ErrNotFound.
func (s *Store) GetGroup(ctx context.Context, groupID int64) (GroupSetting, error) {
	var g GroupSetting
	err := s.DB.QueryRow(ctx, `
		SELECT g.id, g.name, COALESCE(w.source, 'inherit')
		FROM groups g LEFT JOIN windows_update_group_settings w ON w.group_id = g.id
		WHERE g.id = $1`, groupID).Scan(&g.GroupID, &g.Name, &g.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, store.ErrNotFound
	}
	return g, err
}

// SetGroupSource stores a group's setting.
func (s *Store) SetGroupSource(ctx context.Context, groupID int64, src model.UpdateSource) error {
	if !src.Valid() {
		return fmt.Errorf("invalid update source %q", src)
	}
	_, err := s.DB.Exec(ctx, `
		INSERT INTO windows_update_group_settings (group_id, source) VALUES ($1, $2)
		ON CONFLICT (group_id) DO UPDATE SET source = EXCLUDED.source, updated_at = now()`,
		groupID, string(src))
	return mapFK(err)
}

// GroupSourcesFor returns the settings of the groups a server belongs to,
// ordered by group name.
func (s *Store) GroupSourcesFor(ctx context.Context, serverID int64) ([]model.GroupUpdateSource, error) {
	rows, err := s.DB.Query(ctx, `
		SELECT g.id, g.name, COALESCE(w.source, 'inherit')
		FROM group_servers gs
		JOIN groups g ON g.id = gs.group_id
		LEFT JOIN windows_update_group_settings w ON w.group_id = g.id
		WHERE gs.server_id = $1
		ORDER BY g.name`, serverID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (model.GroupUpdateSource, error) {
		var g model.GroupUpdateSource
		err := r.Scan(&g.GroupID, &g.GroupName, &g.Source)
		return g, err
	})
}

func mapFK(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return store.ErrNotFound
	}
	return err
}

// --- Service: the jobs.WindowsUpdatePolicy implementation ---

// Service resolves sources for jobs.
type Service struct{ Store *Store }

// EffectiveSource implements jobs.WindowsUpdatePolicy.
func (s *Service) EffectiveSource(ctx context.Context, srv model.Server) (model.UpdateSource, string, error) {
	set, err := s.Store.GetServer(ctx, srv.ID)
	if err != nil {
		return "", "", err
	}
	groups, err := s.Store.GroupSourcesFor(ctx, srv.ID)
	if err != nil {
		return "", "", err
	}
	src, why := model.ResolveUpdateSource(set.Source, groups)
	return src, why, nil
}

// RecordDetected implements jobs.WindowsUpdatePolicy.
func (s *Service) RecordDetected(ctx context.Context, serverID int64, d osdriver.WindowsUpdateSource) error {
	return s.Store.RecordDetected(ctx, serverID, d)
}
