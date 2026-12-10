package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// API serves the catalog endpoints. Its dependencies on core packages are
// injected as functions so this package does not need the whole Store
// interface (and tests can stub them in one line).
type API struct {
	Store  *Store
	Latest *LatestService
	// ServerLookup loads a server for per-server RBAC (CanOnServer needs
	// its GroupIDs). Must return store.ErrNotFound for unknown ids.
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	// Enqueue creates and queues a job (store.CreateJob + River insert).
	Enqueue func(ctx context.Context, j model.Job) (model.Job, error)
	// Audit is optional; when set, admin changes are recorded.
	Audit func(ctx context.Context, e model.AuditEntry) error
}

// Routes registers the catalog endpoints under /api/v1. Session and CSRF
// middleware are expected to wrap the mux.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	mux.Handle("GET /api/v1/apps", auth.RequireAny(model.RoleViewer, h(a.listApps)))
	mux.Handle("POST /api/v1/apps", auth.Require(model.RoleAdmin, h(a.createApp)))
	mux.Handle("GET /api/v1/apps/{id}", auth.RequireAny(model.RoleViewer, h(a.getApp)))
	mux.Handle("PATCH /api/v1/apps/{id}", auth.Require(model.RoleAdmin, h(a.patchApp)))
	mux.Handle("DELETE /api/v1/apps/{id}", auth.Require(model.RoleAdmin, h(a.deleteApp)))
	mux.Handle("GET /api/v1/apps/{id}/latest", auth.RequireAny(model.RoleViewer, h(a.latest)))
	mux.Handle("GET /api/v1/servers/{id}/apps", auth.RequireAny(model.RoleViewer, h(a.serverApps)))
	mux.Handle("POST /api/v1/servers/{id}/app-check", auth.RequireAny(model.RoleOperator, h(a.appCheck)))
}

func (a *API) listApps(w http.ResponseWriter, r *http.Request) {
	f := AppFilter{OSFamily: r.URL.Query().Get("os_family"), EnabledOnly: r.URL.Query().Get("enabled") == "true"}
	apps, err := a.Store.ListApps(r.Context(), f)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": apps})
}

func (a *API) getApp(w http.ResponseWriter, r *http.Request) {
	app, ok := a.loadApp(w, r)
	if ok {
		writeJSON(w, http.StatusOK, app)
	}
}

func (a *API) createApp(w http.ResponseWriter, r *http.Request) {
	var in model.AppDefinition
	in.Enabled = true // default when the field is omitted
	in.LatestKind = LatestManual
	if !decode(w, r, &in) {
		return
	}
	in.ID, in.BuiltIn = 0, false // never trust these from the client
	if err := ValidateApp(in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	out, err := a.Store.CreateApp(r.Context(), in)
	if errors.Is(err, store.ErrConflict) {
		auth.WriteError(w, http.StatusConflict, "conflict", "an app with key "+in.Key+" already exists")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	a.audit(r, "app.create", out.ID, out)
	writeJSON(w, http.StatusCreated, out)
}

// appPatch uses pointers so we can tell "field omitted" from "set to empty".
type appPatch struct {
	Name         *string `json:"name"`
	Enabled      *bool   `json:"enabled"`
	OSFamily     *string `json:"os_family"`
	DetectKind   *string `json:"detect_kind"`
	DetectTarget *string `json:"detect_target"`
	VersionRegex *string `json:"version_regex"`
	LatestKind   *string `json:"latest_kind"`
	LatestSource *string `json:"latest_source"`
	LatestExpr   *string `json:"latest_expr"`
	LatestManual *string `json:"latest_manual"`
	ArtifactName *string `json:"artifact_name"`
}

func (a *API) patchApp(w http.ResponseWriter, r *http.Request) {
	app, ok := a.loadApp(w, r)
	if !ok {
		return
	}
	var p appPatch
	if !decode(w, r, &p) {
		return
	}
	// Built-ins are refreshed from the embedded YAML on every start, so
	// edits to them would silently vanish. Allow only on/off; to customize
	// a built-in, disable it and create your own definition.
	if app.BuiltIn {
		if p.Name != nil || p.OSFamily != nil || p.DetectKind != nil || p.DetectTarget != nil ||
			p.VersionRegex != nil || p.LatestKind != nil || p.LatestSource != nil ||
			p.LatestExpr != nil || p.LatestManual != nil || p.ArtifactName != nil {
			auth.WriteError(w, http.StatusBadRequest, "bad_request",
				"built-in definitions only allow changing enabled; disable it and create a custom definition instead")
			return
		}
	}
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	set(&app.Name, p.Name)
	set(&app.OSFamily, p.OSFamily)
	set(&app.DetectKind, p.DetectKind)
	set(&app.DetectTarget, p.DetectTarget)
	set(&app.VersionRegex, p.VersionRegex)
	set(&app.LatestKind, p.LatestKind)
	set(&app.LatestSource, p.LatestSource)
	set(&app.LatestExpr, p.LatestExpr)
	set(&app.LatestManual, p.LatestManual)
	set(&app.ArtifactName, p.ArtifactName)
	if p.Enabled != nil {
		app.Enabled = *p.Enabled
	}
	if err := ValidateApp(app); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	out, err := a.Store.UpdateApp(r.Context(), app)
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "app.update", out.ID, p)
	writeJSON(w, http.StatusOK, out)
}

func (a *API) deleteApp(w http.ResponseWriter, r *http.Request) {
	app, ok := a.loadApp(w, r)
	if !ok {
		return
	}
	if app.BuiltIn {
		auth.WriteError(w, http.StatusConflict, "conflict", "built-in definitions cannot be deleted; disable them instead")
		return
	}
	if err := a.Store.DeleteApp(r.Context(), app.ID); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "app.delete", app.ID, map[string]string{"key": app.Key})
	w.WriteHeader(http.StatusNoContent)
}

// latest serves the cached latest version. ?refresh=true bypasses the
// cache, which costs an outbound request, so it needs operator.
func (a *API) latest(w http.ResponseWriter, r *http.Request) {
	app, ok := a.loadApp(w, r)
	if !ok {
		return
	}
	refresh := r.URL.Query().Get("refresh") == "true"
	if refresh {
		if p, _ := auth.FromContext(r.Context()); !p.HasAny(model.RoleOperator) {
			auth.WriteError(w, http.StatusForbidden, "forbidden", "refresh requires role operator")
			return
		}
	}
	info, err := a.Latest.Latest(r.Context(), app, refresh)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (a *API) serverApps(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleViewer)
	if !ok {
		return
	}
	sts, err := a.Store.ListStatuses(r.Context(), srv.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": sts})
}

func (a *API) appCheck(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleOperator)
	if !ok {
		return
	}
	p, _ := auth.FromContext(r.Context())
	job, err := a.Enqueue(r.Context(), model.Job{
		Kind: model.JobAppCheck, ServerID: srv.ID, Status: model.JobQueued,
		Params: json.RawMessage(`{}`), RequestedBy: p.Username,
	})
	if errors.Is(err, store.ErrConflict) {
		auth.WriteError(w, http.StatusConflict, "conflict", "server already has an active job")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

// serverFor loads {id} and checks the caller has role on that server
// (globally or through one of its groups). Unknown and forbidden servers
// both 404 so users cannot probe for servers outside their scope.
func (a *API) serverFor(w http.ResponseWriter, r *http.Request, role model.Role) (model.Server, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return model.Server{}, false
	}
	srv, err := a.ServerLookup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return srv, false
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return srv, false
	}
	if !p.CanOnServer(role, srv.GroupIDs) {
		auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(role)+" on this server")
		return srv, false
	}
	return srv, true
}

func (a *API) loadApp(w http.ResponseWriter, r *http.Request) (model.AppDefinition, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return model.AppDefinition{}, false
	}
	app, err := a.Store.GetApp(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return app, false
	}
	return app, true
}

func (a *API) audit(r *http.Request, action string, id int64, details any) {
	if a.Audit == nil {
		return
	}
	p, _ := auth.FromContext(r.Context())
	b, _ := json.Marshal(details)
	if err := a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: action,
		Target: "app:" + strconv.FormatInt(id, 10), Details: b}); err != nil {
		slog.Error("audit failed", "action", action, "err", err)
	}
}

// --- small HTTP helpers (kept local so the package stands alone) ---------

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields() // typos like "detect_kidn" should fail loudly
	if err := dec.Decode(v); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		internalError(w, err)
	}
}

// internalError logs the detail and returns a generic message, so SQL or
// network errors do not leak to clients.
func internalError(w http.ResponseWriter, err error) {
	slog.Error("catalog api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}
