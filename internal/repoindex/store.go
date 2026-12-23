package repoindex

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"golang.org/x/crypto/openpgp" //nolint:staticcheck
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose SQL migrations (01200+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_repoindex_version"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Store keeps repository sources and their package lists.
type Store struct{ DB DB }

// NewStore returns a Store over db.
func NewStore(db DB) *Store { return &Store{DB: db} }

// Source is a configured vendor repository.
type Source struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // "deb"
	BaseURL    string   `json:"base_url"`
	Suite      string   `json:"suite"`
	Components []string `json:"components"`
	Arch       string   `json:"arch"`
	OSID       string   `json:"os_id"`      // os-release ID of the servers it serves, e.g. ubuntu
	OSVersion  string   `json:"os_version"` // os-release VERSION_ID, e.g. 24.04
	Keyring    string   `json:"keyring"`    // built-in keyring name, e.g. ubuntu (deb)
	// KeyringPEM is the armored public key that signs an rpm repository's
	// repomd.xml; the operator supplies it when adding the source.
	KeyringPEM string `json:"keyring_pem,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// Deb returns the fetch description of a deb source.
func (s Source) Deb() DebSource {
	return DebSource{BaseURL: s.BaseURL, Suite: s.Suite, Components: s.Components, Arch: s.Arch}
}

// AddSource creates a source. The URL must be http(s).
func (st *Store) AddSource(ctx context.Context, s Source) (Source, error) {
	if !strings.HasPrefix(s.BaseURL, "https://") && !strings.HasPrefix(s.BaseURL, "http://") {
		return s, errors.New("base_url must be an http(s) URL")
	}
	if s.Kind == "" {
		s.Kind = "deb"
	}
	if s.OSID == "" || s.OSVersion == "" {
		return s, errors.New("os_id and os_version are required")
	}
	switch s.Kind {
	case "deb":
		if _, ok := Keyring(s.Keyring); !ok {
			return s, fmt.Errorf("unknown keyring %q", s.Keyring)
		}
		if s.Name == "" || s.Suite == "" || s.Arch == "" || len(s.Components) == 0 {
			return s, errors.New("name, suite, arch and components are required")
		}
	case "rpm":
		if s.Name == "" || s.Arch == "" {
			return s, errors.New("name and arch are required")
		}
		if _, err := openpgp.ReadArmoredKeyRing(strings.NewReader(s.KeyringPEM)); err != nil {
			return s, errors.New("keyring_pem must be the repository's armored OpenPGP public key")
		}
		s.Suite, s.Components, s.Keyring = "", []string{}, ""
	default:
		return s, fmt.Errorf("unknown kind %q", s.Kind)
	}
	err := st.DB.QueryRow(ctx, `INSERT INTO repo_sources (name, kind, base_url, suite, components, arch, os_id, os_version, keyring, keyring_pem, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
		s.Name, s.Kind, s.BaseURL, s.Suite, s.Components, s.Arch, s.OSID, s.OSVersion, s.Keyring, s.KeyringPEM, s.Enabled).Scan(&s.ID)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return s, fmt.Errorf("%w: a source named %q exists", store.ErrConflict, s.Name)
	}
	return s, err
}

// ListSources returns every source, or only enabled ones.
func (st *Store) ListSources(ctx context.Context, enabledOnly bool) ([]Source, error) {
	rows, err := st.DB.Query(ctx, `SELECT id, name, kind, base_url, suite, components, arch, os_id, os_version, keyring, keyring_pem, enabled
		FROM repo_sources WHERE NOT $1 OR enabled ORDER BY name`, enabledOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		var s Source
		if err := rows.Scan(&s.ID, &s.Name, &s.Kind, &s.BaseURL, &s.Suite, &s.Components, &s.Arch, &s.OSID, &s.OSVersion, &s.Keyring, &s.KeyringPEM, &s.Enabled); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ReplacePackages swaps a source's package list for the given indexes
// ("suite/component" keys, as FetchIndexes returns) in one transaction and
// records the sync time. An empty err clears the last error.
func (st *Store) ReplacePackages(ctx context.Context, sourceID int64, indexes map[string][]DebPackage) error {
	tx, err := st.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM repo_packages WHERE source_id=$1`, sourceID); err != nil {
		return err
	}
	for key, pkgs := range indexes {
		comp := key[strings.LastIndex(key, "/")+1:]
		batch := &pgx.Batch{}
		for _, p := range pkgs {
			batch.Queue(`INSERT INTO repo_packages (source_id, component, name, version, arch, filename, size_bytes, sha256)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
				sourceID, comp, p.Name, p.Version, p.Arch, p.Filename, p.Size, p.SHA256)
		}
		br := tx.SendBatch(ctx, batch)
		for range pkgs {
			if _, err := br.Exec(); err != nil {
				br.Close()
				return err
			}
		}
		if err := br.Close(); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE repo_sources SET last_sync=now(), last_error='' WHERE id=$1`, sourceID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeleteSource removes a source and its package list.
func (st *Store) DeleteSource(ctx context.Context, id int64) error {
	tag, err := st.DB.Exec(ctx, `DELETE FROM repo_sources WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// SetSyncError records a failed sync without touching the package list.
func (st *Store) SetSyncError(ctx context.Context, sourceID int64, msg string) error {
	_, err := st.DB.Exec(ctx, `UPDATE repo_sources SET last_error=$2 WHERE id=$1`, sourceID, msg)
	return err
}

// Packages returns a source's packages as a repository label -> list map,
// ready for FindDebUpdates.
func (st *Store) Packages(ctx context.Context, sourceID int64, suite string) (map[string][]DebPackage, error) {
	rows, err := st.DB.Query(ctx, `SELECT component, name, version, arch, filename, size_bytes, sha256
		FROM repo_packages WHERE source_id=$1`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]DebPackage{}
	for rows.Next() {
		var comp string
		var p DebPackage
		if err := rows.Scan(&comp, &p.Name, &p.Version, &p.Arch, &p.Filename, &p.Size, &p.SHA256); err != nil {
			return nil, err
		}
		out[suite+"/"+comp] = append(out[suite+"/"+comp], p)
	}
	return out, rows.Err()
}

// Sync fetches a source, verifies it, and stores the result. On failure the
// previous package list stays and the error is recorded on the source.
func (st *Store) Sync(ctx context.Context, f *Fetcher, s Source) error {
	var idx map[string][]DebPackage
	var err error
	if s.Kind == "rpm" {
		var pk []RPMPackage
		pk, err = f.FetchRPMIndex(ctx, RPMSource{BaseURL: s.BaseURL})
		if err == nil {
			idx = map[string][]DebPackage{"rpm/rpm": rpmToRows(pk)}
		}
	} else {
		idx, err = f.FetchIndexes(ctx, s.Deb())
	}
	if err != nil {
		_ = st.SetSyncError(ctx, s.ID, err.Error())
		return err
	}
	return st.ReplacePackages(ctx, s.ID, idx)
}

// rpmToRows stores rpm packages in the shared package table, whose columns
// match: name, [epoch:]version-release, arch, filename, size and SHA-256.
func rpmToRows(pk []RPMPackage) []DebPackage {
	out := make([]DebPackage, len(pk))
	for i, p := range pk {
		out[i] = DebPackage{Name: p.Name, Version: p.Version, Arch: p.Arch, Filename: p.Filename, Size: p.Size, SHA256: p.SHA256}
	}
	return out
}

// RPMPackages returns an rpm source's packages.
func (st *Store) RPMPackages(ctx context.Context, sourceID int64) ([]RPMPackage, error) {
	m, err := st.Packages(ctx, sourceID, "rpm")
	if err != nil {
		return nil, err
	}
	var out []RPMPackage
	for _, list := range m {
		for _, p := range list {
			out = append(out, RPMPackage{Name: p.Name, Arch: p.Arch, Version: p.Version, Filename: p.Filename, Size: p.Size, SHA256: p.SHA256})
		}
	}
	return out, nil
}

// SourceStatus is a source with its last sync outcome.
type SourceStatus struct {
	Source
	LastSync  *time.Time `json:"last_sync"`
	LastError string     `json:"last_error"`
	Packages  int        `json:"packages"`
}

// ListSourceStatus lists all sources with sync status and package counts.
func (st *Store) ListSourceStatus(ctx context.Context) ([]SourceStatus, error) {
	rows, err := st.DB.Query(ctx, `SELECT s.id, s.name, s.kind, s.base_url, s.suite, s.components, s.arch,
		s.os_id, s.os_version, s.keyring, s.enabled, s.last_sync, s.last_error,
		(SELECT count(*) FROM repo_packages p WHERE p.source_id = s.id)
		FROM repo_sources s ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SourceStatus{}
	for rows.Next() {
		var s SourceStatus
		if err := rows.Scan(&s.ID, &s.Name, &s.Kind, &s.BaseURL, &s.Suite, &s.Components, &s.Arch, &s.OSID, &s.OSVersion,
			&s.Keyring, &s.Enabled, &s.LastSync, &s.LastError, &s.Packages); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
