package repoindex

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// API serves the repository source endpoints.
//
//	GET    /api/v1/repo-sources              list (viewer)
//	POST   /api/v1/repo-sources              add (admin)
//	DELETE /api/v1/repo-sources/{id}         remove (admin)
//	POST   /api/v1/repo-sources/{id}/sync    sync now, in the background (admin)
//	GET    /api/v1/servers/{id}/repo-updates updates found without the OS updater (viewer)
//	POST   /api/v1/servers/{id}/repo-updates/install  download, verify and install the named ones (operator)
type API struct {
	Svc          *Service
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	ListPackages func(ctx context.Context, serverID int64, q string) ([]model.Package, error)
	Audit        func(ctx context.Context, e model.AuditEntry) error
	// Cache and Enqueue turn found updates into an install job.
	Cache   jobs.PatchCache
	Enqueue func(ctx context.Context, j model.Job) (model.Job, error)
	// Background runs sync work (nil: a goroutine with a 30 minute limit).
	Background func(f func(context.Context))
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	const p = "/api/v1/repo-sources"
	mux.Handle("GET "+p, auth.RequireAny(model.RoleViewer, h(a.list)))
	mux.Handle("POST "+p, auth.Require(model.RoleAdmin, h(a.create)))
	mux.Handle("DELETE "+p+"/{id}", auth.Require(model.RoleAdmin, h(a.remove)))
	mux.Handle("POST "+p+"/{id}/sync", auth.Require(model.RoleAdmin, h(a.sync)))
	mux.Handle("GET /api/v1/servers/{id}/repo-updates", auth.RequireAny(model.RoleViewer, h(a.serverUpdates)))
	mux.Handle("POST /api/v1/servers/{id}/repo-updates/install", auth.RequireAny(model.RoleOperator, h(a.install)))
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	items, err := a.Svc.Store.ListSourceStatus(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string   `json:"name"`
		BaseURL    string   `json:"base_url"`
		Suite      string   `json:"suite"`
		Components []string `json:"components"`
		Arch       string   `json:"arch"`
		OSID       string   `json:"os_id"`
		OSVersion  string   `json:"os_version"`
		Keyring    string   `json:"keyring"`
		Kind       string   `json:"kind"`
		KeyringPEM string   `json:"keyring_pem"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
		return
	}
	src, err := a.Svc.Store.AddSource(r.Context(), Source{Name: in.Name, BaseURL: in.BaseURL, Suite: in.Suite,
		Components: in.Components, Arch: in.Arch, OSID: in.OSID, OSVersion: in.OSVersion, Keyring: in.Keyring, Kind: in.Kind, KeyringPEM: in.KeyringPEM, Enabled: true})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, err)
			return
		}
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	a.audit(r, "repo_source.create", src.Name)
	writeJSON(w, http.StatusCreated, src)
}

func (a *API) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := a.Svc.Store.DeleteSource(r.Context(), id); err != nil {
		fail(w, err)
		return
	}
	a.audit(r, "repo_source.delete", strconv.FormatInt(id, 10))
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) sync(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srcs, err := a.Svc.Store.ListSources(r.Context(), false)
	if err != nil {
		fail(w, err)
		return
	}
	for _, s := range srcs {
		if s.ID != id {
			continue
		}
		run := a.Background
		if run == nil {
			run = func(f func(context.Context)) {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
					defer cancel()
					f(ctx)
				}()
			}
		}
		run(func(ctx context.Context) {
			if err := a.Svc.SyncSource(ctx, s); err != nil {
				slog.Warn("repo sync failed", "source", s.Name, "err", err)
			}
		})
		a.audit(r, "repo_source.sync", s.Name)
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "syncing"})
		return
	}
	fail(w, store.ErrNotFound)
}

func (a *API) serverUpdates(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	srv, err := a.ServerLookup(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	if p, _ := auth.FromContext(r.Context()); !p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return
	}
	pkgs, err := a.ListPackages(r.Context(), id, "")
	if err != nil {
		fail(w, err)
		return
	}
	ups, err := a.Svc.UpdatesFor(r.Context(), srv, pkgs)
	if err != nil {
		fail(w, err)
		return
	}
	if ups == nil {
		ups = []ServerUpdate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ups})
}

func (a *API) audit(r *http.Request, action, detail string) {
	if a.Audit == nil {
		return
	}
	p, _ := auth.FromContext(r.Context())
	_ = a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: action, Target: detail})
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		slog.Error("repo sources api", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// install downloads the named packages from the vendor mirror (verified),
// caches them, and queues a normal install job that installs exactly those
// files on the server.
func (a *API) install(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Packages []string `json:"packages"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
		return
	}
	srv, err := a.ServerLookup(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanOnServer(model.RoleOperator, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return
	}
	if a.Cache == nil || a.Enqueue == nil {
		auth.WriteError(w, http.StatusServiceUnavailable, "unavailable", "installing from the vendor repository is not available")
		return
	}
	pkgs, err := a.ListPackages(r.Context(), id, "")
	if err != nil {
		fail(w, err)
		return
	}
	ups, err := a.Svc.UpdatesFor(r.Context(), srv, pkgs)
	if err != nil {
		fail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	files, err := a.Svc.Deliver(ctx, a.Cache, ups, in.Packages)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	ip := model.InstallParams{}
	for _, f := range files {
		ip.Files = append(ip.Files, f.InstallFile)
	}
	raw, _ := json.Marshal(ip)
	j, err := a.Enqueue(r.Context(), model.Job{Kind: model.JobInstall, ServerID: id, Params: raw, RequestedBy: p.Username})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			auth.WriteError(w, http.StatusConflict, "conflict", "server already has a queued or running job that changes it")
			return
		}
		fail(w, err)
		return
	}
	a.audit(r, "repo_updates.install", srv.Name)
	writeJSON(w, http.StatusAccepted, j)
}
