// Package settings holds application-wide settings: today the defaults a new
// deployment plan starts from. They are stored as one JSON document per key
// in app_settings, so adding a setting needs no migration.
package settings

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// Migrations holds this package's goose SQL migrations (00700+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_settings_version"

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PlanDefaults pre-fill the New plan dialog. They never change an existing plan.
type PlanDefaults struct {
	MaxParallel           int    `json:"max_parallel"`             // 0 = unlimited
	MaxFailures           int    `json:"max_failures"`             // 0 = never stop
	HealthCheckTimeoutSec int    `json:"health_check_timeout_sec"` // 0 = built-in default (600)
	SnapshotMode          string `json:"snapshot_mode"`            // default | all | skip
	SnapshotRequired      bool   `json:"snapshot_required"`
	Reboot                string `json:"reboot"` // never | if_required | always
	SecurityOnly          bool   `json:"security_only"`
}

// Settings is the whole settings document returned by the API.
type Settings struct {
	PlanDefaults PlanDefaults `json:"plan_defaults"`
	// RebootCallback is the global opt-in for the "server is back" callback
	// (internal/callback). Off by default; a server can override it.
	RebootCallback RebootCallback `json:"reboot_callback"`
	// ErrorBundles controls the post-mortem capture for failed jobs.
	ErrorBundles ErrorBundles `json:"error_bundles"`
}

// ErrorBundles says whether the server captures event logs from a server
// whose job failed, and how long error bundles stay available. The job
// log and error are always kept with the job itself.
type ErrorBundles struct {
	// Enabled turns the failure-time capture of server logs on or off.
	// Bundles can still be downloaded for jobs captured before it was off.
	Enabled bool `json:"enabled"`
	// RetentionDays is how long a bundle is listed, downloadable and
	// stored, counted from when its job finished. 0 keeps them forever.
	RetentionDays int `json:"retention_days"`
}

// Validate checks values.
func (e ErrorBundles) Validate() error {
	if e.RetentionDays < 0 || e.RetentionDays > 3650 {
		return errors.New("error_bundles.retention_days must be between 0 and 3650")
	}
	return nil
}

// RebootCallback is the global callback setting.
type RebootCallback struct {
	Enabled bool `json:"enabled"`
}

// Defaults are what is used until an admin saves something else.
func Defaults() Settings {
	return Settings{PlanDefaults: PlanDefaults{
		MaxParallel: 2, SnapshotMode: "default", SnapshotRequired: true, Reboot: "if_required",
	}, ErrorBundles: ErrorBundles{Enabled: true, RetentionDays: 30}}
}

// Validate checks values and reports the first problem.
func (p PlanDefaults) Validate() error {
	if p.MaxParallel < 0 || p.MaxFailures < 0 || p.HealthCheckTimeoutSec < 0 {
		return errors.New("max_parallel, max_failures and health_check_timeout_sec must be >= 0")
	}
	switch p.SnapshotMode {
	case "default", "all", "skip":
	default:
		return errors.New("snapshot_mode must be default, all or skip")
	}
	switch p.Reboot {
	case "never", "if_required", "always":
	default:
		return errors.New("reboot must be never, if_required or always")
	}
	return nil
}

const planKey = "plan_defaults"

// Store reads and writes settings.
type Store struct{ DB DB }

// Get returns the saved settings, or Defaults when nothing is saved.
func (s *Store) Get(ctx context.Context) (Settings, error) {
	out := Defaults()
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT value FROM app_settings WHERE key=$1`, planKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.getBundles(ctx, out)
	}
	if err != nil {
		return out, err
	}
	// Unmarshal over the defaults so a field added later keeps its default.
	if err := json.Unmarshal(raw, &out.PlanDefaults); err != nil {
		return Defaults(), fmt.Errorf("settings %s: %w", planKey, err)
	}
	return s.getBundles(ctx, out)
}

const bundlesKey = "error_bundles"

func (s *Store) getBundles(ctx context.Context, out Settings) (Settings, error) {
	out, err := s.getCallback(ctx, out)
	if err != nil {
		return out, err
	}
	var raw []byte
	err = s.DB.QueryRow(ctx, `SELECT value FROM app_settings WHERE key=$1`, bundlesKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out.ErrorBundles); err != nil {
		return Defaults(), fmt.Errorf("settings %s: %w", bundlesKey, err)
	}
	return out, nil
}

const callbackKey = "reboot_callback"

func (s *Store) getCallback(ctx context.Context, out Settings) (Settings, error) {
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT value FROM app_settings WHERE key=$1`, callbackKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out.RebootCallback); err != nil {
		return Defaults(), fmt.Errorf("settings %s: %w", callbackKey, err)
	}
	return out, nil
}

// Put saves the settings.
func (s *Store) Put(ctx context.Context, v Settings) error {
	cb, err := json.Marshal(v.RebootCallback)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO app_settings (key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, callbackKey, cb); err != nil {
		return err
	}
	eb, err := json.Marshal(v.ErrorBundles)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO app_settings (key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, bundlesKey, eb); err != nil {
		return err
	}
	raw, err := json.Marshal(v.PlanDefaults)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, `INSERT INTO app_settings (key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, planKey, raw)
	return err
}

// API serves GET and PUT /api/v1/settings.
type API struct {
	Store *Store
	// Audit is optional.
	Audit func(ctx context.Context, e model.AuditEntry) error
}

// Routes registers the endpoints: anyone signed in may read, admins write.
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/settings", auth.RequireAny(model.RoleViewer, http.HandlerFunc(a.get)))
	mux.Handle("PUT /api/v1/settings", auth.Require(model.RoleAdmin, http.HandlerFunc(a.put)))
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	s, err := a.Store.Get(r.Context())
	if err != nil {
		slog.Error("settings get", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) put(w http.ResponseWriter, r *http.Request) {
	// Fields the request leaves out keep their saved values, so a client
	// that predates a setting cannot reset it.
	in, err := a.Store.Get(r.Context())
	if err != nil {
		slog.Error("settings get", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+err.Error())
		return
	}
	if err := in.PlanDefaults.Validate(); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := in.ErrorBundles.Validate(); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := a.Store.Put(r.Context(), in); err != nil {
		slog.Error("settings put", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if a.Audit != nil {
		p, _ := auth.FromContext(r.Context())
		b, _ := json.Marshal(in)
		if err := a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: "settings.update", Target: "settings", Details: b}); err != nil {
			slog.Error("audit failed", "action", "settings.update", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, in)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
