package winupdate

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
	"github.com/wilminator/patchwright/internal/winupdate/mucatalog"
)

// API serves the update-source settings and the catalog endpoints.
type API struct {
	Store    *Store
	Importer *Importer
	// ServerLookup loads a server for per-server RBAC; must return
	// store.ErrNotFound for unknown ids.
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	// Audit is optional.
	Audit func(ctx context.Context, e model.AuditEntry) error
}

// Routes registers the endpoints.
//
// Roles: reading settings follows the server's or group's viewer access.
// Changing a server's source needs admin on that server, a group's needs
// global admin (like editing the group). Searching the catalog needs
// operator; importing creates an artifact, which is admin-only everywhere.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	mux.Handle("GET /api/v1/servers/{id}/windows-update", auth.RequireAny(model.RoleViewer, h(a.getServer)))
	mux.Handle("PUT /api/v1/servers/{id}/windows-update", auth.RequireAny(model.RoleAdmin, h(a.putServer)))
	mux.Handle("GET /api/v1/windows-update/groups", auth.RequireAny(model.RoleViewer, h(a.listGroups)))
	mux.Handle("GET /api/v1/groups/{id}/windows-update", auth.RequireAny(model.RoleViewer, h(a.getGroup)))
	mux.Handle("PUT /api/v1/groups/{id}/windows-update", auth.Require(model.RoleAdmin, h(a.putGroup)))

	mux.Handle("GET /api/v1/microsoft-catalog/search", auth.RequireAny(model.RoleOperator, h(a.search)))
	mux.Handle("GET /api/v1/microsoft-catalog/updates/{uid}", auth.RequireAny(model.RoleOperator, h(a.files)))
	mux.Handle("GET /api/v1/microsoft-catalog/imports", auth.RequireAny(model.RoleViewer, h(a.listImports)))
	mux.Handle("POST /api/v1/microsoft-catalog/imports", auth.Require(model.RoleAdmin, h(a.startImport)))
	mux.Handle("GET /api/v1/microsoft-catalog/imports/{id}", auth.RequireAny(model.RoleViewer, h(a.getImport)))
}

// ServerView is the GET answer for a server: its own setting, the groups'
// settings, the effective source with the reason, and what was detected.
type ServerView struct {
	ServerSetting
	Groups          []model.GroupUpdateSource `json:"groups"`
	Effective       model.UpdateSource        `json:"effective"`
	EffectiveReason string                    `json:"effective_reason"`
	Warning         string                    `json:"warning,omitempty"`
}

func (a *API) serverView(ctx context.Context, id int64) (ServerView, error) {
	set, err := a.Store.GetServer(ctx, id)
	if err != nil {
		return ServerView{}, err
	}
	groups, err := a.Store.GroupSourcesFor(ctx, id)
	if err != nil {
		return ServerView{}, err
	}
	v := ServerView{ServerSetting: set, Groups: groups}
	v.Effective, v.EffectiveReason = model.ResolveUpdateSource(set.Source, groups)
	if d := set.Detected; d != nil && d.NoInternet && v.Effective.BypassesWSUS() {
		v.Warning = "This server has the policy \"Do not connect to any Windows Update Internet locations\", " +
			"so it cannot bypass WSUS; scans and installs will fail until that policy is removed or the source is set to device."
	}
	return v, nil
}

func (a *API) getServer(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleViewer)
	if !ok {
		return
	}
	v, err := a.serverView(r.Context(), srv.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

type sourceBody struct {
	Source model.UpdateSource `json:"source"`
}

func readSource(w http.ResponseWriter, r *http.Request) (model.UpdateSource, bool) {
	var b sourceBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&b); err != nil || !b.Source.Valid() {
		names := make([]string, 0, len(model.UpdateSources))
		for _, s := range model.UpdateSources {
			names = append(names, string(s))
		}
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "source must be one of: "+strings.Join(names, ", "))
		return "", false
	}
	return b.Source, true
}

func (a *API) putServer(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleAdmin)
	if !ok {
		return
	}
	src, ok := readSource(w, r)
	if !ok {
		return
	}
	if err := a.Store.SetServerSource(r.Context(), srv.ID, src); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "server.windows_update_source", "server:"+strconv.FormatInt(srv.ID, 10), map[string]any{"source": src})
	v, err := a.serverView(r.Context(), srv.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) {
	all, err := a.Store.ListGroups(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	p, _ := auth.FromContext(r.Context())
	out := []GroupSetting{}
	for _, g := range all {
		if canSeeGroup(p, g.GroupID) {
			out = append(out, g)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func canSeeGroup(p auth.Principal, id int64) bool {
	if p.Has(model.RoleViewer) {
		return true
	}
	_, ok := p.GroupRoles[id]
	return ok
}

func (a *API) getGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	p, _ := auth.FromContext(r.Context())
	if !canSeeGroup(p, id) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "group not found")
		return
	}
	g, err := a.Store.GetGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (a *API) putGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	src, ok := readSource(w, r)
	if !ok {
		return
	}
	if err := a.Store.SetGroupSource(r.Context(), id, src); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "group.windows_update_source", "group:"+strconv.FormatInt(id, 10), map[string]any{"source": src})
	g, err := a.Store.GetGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

// --- Catalog ---

func (a *API) search(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" || len(q) > 200 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "q (1-200 characters) is required, e.g. a KB number")
		return
	}
	// Optional server_id: mark each row with whether it covers that
	// server's Windows, so the UI can hide or dim the others.
	var target *model.Server
	if raw := r.URL.Query().Get("server_id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid server_id")
			return
		}
		srv, err := a.ServerLookup(r.Context(), id)
		if err != nil {
			storeError(w, err)
			return
		}
		if p, _ := auth.FromContext(r.Context()); !p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
			auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
			return
		}
		target = &srv
	}
	ups, err := a.Importer.Catalog.Search(r.Context(), q)
	if err != nil {
		catalogError(w, err)
		return
	}
	if target != nil && target.OSFamily == "windows" {
		for i := range ups {
			if ok, known := mucatalog.AppliesTo(ups[i].Products, target.OSName, target.OSVersion); known {
				ups[i].Applies = &ok
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ups})
}

// FilesView is an update's files, each with the artifact Patchwright
// would create from it (editable before importing).
type FilesView struct {
	ID    string     `json:"id"`
	Title string     `json:"title"`
	Files []FileView `json:"files"`
}

// FileView is one file plus its suggested artifact.
type FileView struct {
	mucatalog.File
	Suggested Suggestion `json:"suggested"`
}

func (a *API) files(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !mucatalog.ValidID(uid) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid update id")
		return
	}
	d, err := a.Importer.Catalog.Files(r.Context(), uid)
	if err != nil {
		catalogError(w, err)
		return
	}
	out := FilesView{ID: d.ID, Title: d.Title}
	for _, f := range d.Files {
		out.Files = append(out.Files, FileView{File: f, Suggested: Suggest(d.ID, d.Title, f, a.Importer.now())})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) listImports(w http.ResponseWriter, r *http.Request) {
	list, err := a.Importer.List(r.Context(), 100)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) getImport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	imp, err := a.Importer.Get(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}

func (a *API) startImport(w http.ResponseWriter, r *http.Request) {
	var req ImportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	p, _ := auth.FromContext(r.Context())
	imp, err := a.Importer.Start(r.Context(), req, p.Username)
	switch {
	case errors.Is(err, ErrBadRequest):
		auth.WriteError(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), ErrBadRequest.Error()+": "))
		return
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": "))
		return
	case err != nil:
		catalogError(w, err)
		return
	}
	a.audit(r, "microsoft_catalog.import", "catalog_import:"+strconv.FormatInt(imp.ID, 10), imp)
	writeJSON(w, http.StatusAccepted, imp)
}

// catalogError reports a failure to reach or understand the catalog as
// 502: the problem is upstream (or the egress firewall), not the request.
func catalogError(w http.ResponseWriter, err error) {
	slog.Warn("microsoft catalog", "err", err)
	auth.WriteError(w, http.StatusBadGateway, "upstream",
		"Microsoft Update Catalog: "+err.Error()+" (the server needs outbound HTTPS to www.catalog.update.microsoft.com and *.download.windowsupdate.com or *.dl.delivery.mp.microsoft.com)")
}

// --- helpers ---

func (a *API) serverFor(w http.ResponseWriter, r *http.Request, role model.Role) (model.Server, bool) {
	id, ok := pathID(w, r, "id")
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

func (a *API) audit(r *http.Request, action, target string, details any) {
	if a.Audit == nil {
		return
	}
	p, _ := auth.FromContext(r.Context())
	b, _ := json.Marshal(details)
	if err := a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: action, Target: target, Details: b}); err != nil {
		slog.Error("audit failed", "action", action, "err", err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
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

func internalError(w http.ResponseWriter, err error) {
	slog.Error("winupdate api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}
