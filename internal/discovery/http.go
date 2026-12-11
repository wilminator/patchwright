package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// JobKind is the job kind of one server's discovery scan.
const JobKind model.JobKind = "discovery_scan"

// API serves the discovery endpoints under /api/v1/discovery. Findings are
// reported through /api/v1/reports/discovery (reports package) and
// /api/v1/servers/{id}/discovery.
type API struct {
	Store        *Store
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	// ListServers returns every server (group expansion; RBAC is applied here).
	ListServers func(ctx context.Context) ([]model.Server, error)
	Enqueue     func(ctx context.Context, j model.Job) (model.Job, error)
	Audit       func(ctx context.Context, e model.AuditEntry) error
	// CVE runs background feed updates (nil: only file import works).
	CVE *CVEService
}

// Routes registers the endpoints. Session and CSRF middleware wrap the mux.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	const p = "/api/v1/discovery"
	mux.Handle("GET "+p+"/definitions", auth.RequireAny(model.RoleViewer, h(a.listDefs)))
	mux.Handle("POST "+p+"/definitions", auth.Require(model.RoleAdmin, h(a.createDef)))
	mux.Handle("GET "+p+"/definitions/{id}", auth.RequireAny(model.RoleViewer, h(a.getDef)))
	mux.Handle("PATCH "+p+"/definitions/{id}", auth.Require(model.RoleAdmin, h(a.patchDef)))
	mux.Handle("DELETE "+p+"/definitions/{id}", auth.Require(model.RoleAdmin, h(a.deleteDef)))
	mux.Handle("GET "+p+"/defaults", auth.RequireAny(model.RoleViewer, h(a.getDefaults)))
	mux.Handle("PUT "+p+"/defaults", auth.Require(model.RoleAdmin, h(a.putDefaults)))
	mux.Handle("POST "+p+"/scans", auth.RequireAny(model.RoleOperator, h(a.startScans)))
	mux.Handle("GET "+p+"/cve/status", auth.RequireAny(model.RoleViewer, h(a.cveStatus)))
	mux.Handle("POST "+p+"/cve/sync", auth.Require(model.RoleAdmin, h(a.cveSync)))
	mux.Handle("POST "+p+"/cve/import", auth.Require(model.RoleAdmin, h(a.cveImport)))
	mux.Handle("GET "+p+"/cve/suggestions", auth.RequireAny(model.RoleViewer, h(a.cveSuggestions)))
	mux.Handle("GET "+p+"/cve", auth.RequireAny(model.RoleViewer, h(a.cveList)))
	mux.Handle("GET /api/v1/servers/{id}/discovery", auth.RequireAny(model.RoleViewer, h(a.serverFindings)))
}

func (a *API) listDefs(w http.ResponseWriter, r *http.Request) {
	f := DefFilter{OSFamily: r.URL.Query().Get("os_family"), EnabledOnly: r.URL.Query().Get("enabled") == "true"}
	defs, err := a.Store.ListDefinitions(r.Context(), f)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": defs})
}

func (a *API) getDef(w http.ResponseWriter, r *http.Request) {
	if d, ok := a.loadDef(w, r); ok {
		writeJSON(w, http.StatusOK, d)
	}
}

func (a *API) createDef(w http.ResponseWriter, r *http.Request) {
	in := Definition{Enabled: true}
	if !decode(w, r, &in) {
		return
	}
	in.ID, in.BuiltIn = 0, false
	if err := ValidateDefinition(in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	out, err := a.Store.CreateDefinition(r.Context(), in)
	if errors.Is(err, store.ErrConflict) {
		auth.WriteError(w, http.StatusConflict, "conflict", "a definition with key "+in.Key+" already exists")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	a.audit(r, "discovery.definition.create", "definition:"+strconv.FormatInt(out.ID, 10), out)
	writeJSON(w, http.StatusCreated, out)
}

type defPatch struct {
	Name           *string          `json:"name"`
	Enabled        *bool            `json:"enabled"`
	OSFamily       *string          `json:"os_family"`
	Category       *string          `json:"category"`
	Description    *string          `json:"description"`
	Patterns       *[]string        `json:"patterns"`
	CPEs           *[]string        `json:"cpes"`
	VersionMethods *[]VersionMethod `json:"version_methods"`
}

func (a *API) patchDef(w http.ResponseWriter, r *http.Request) {
	d, ok := a.loadDef(w, r)
	if !ok {
		return
	}
	var p defPatch
	if !decode(w, r, &p) {
		return
	}
	if d.BuiltIn && (p.Name != nil || p.OSFamily != nil || p.Category != nil || p.Description != nil ||
		p.Patterns != nil || p.CPEs != nil || p.VersionMethods != nil) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request",
			"built-in definitions only allow changing enabled; disable it and create a custom definition instead")
		return
	}
	if p.Name != nil {
		d.Name = *p.Name
	}
	if p.OSFamily != nil {
		d.OSFamily = *p.OSFamily
	}
	if p.Category != nil {
		d.Category = *p.Category
	}
	if p.Description != nil {
		d.Description = *p.Description
	}
	if p.Patterns != nil {
		d.Patterns = *p.Patterns
	}
	if p.CPEs != nil {
		d.CPEs = *p.CPEs
	}
	if p.VersionMethods != nil {
		d.VersionMethods = *p.VersionMethods
	}
	if p.Enabled != nil {
		d.Enabled = *p.Enabled
	}
	if err := ValidateDefinition(d); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	out, err := a.Store.UpdateDefinition(r.Context(), d)
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "discovery.definition.update", "definition:"+strconv.FormatInt(out.ID, 10), p)
	writeJSON(w, http.StatusOK, out)
}

func (a *API) deleteDef(w http.ResponseWriter, r *http.Request) {
	d, ok := a.loadDef(w, r)
	if !ok {
		return
	}
	if d.BuiltIn {
		auth.WriteError(w, http.StatusConflict, "conflict", "built-in definitions cannot be deleted; disable them instead")
		return
	}
	if err := a.Store.DeleteDefinition(r.Context(), d.ID); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "discovery.definition.delete", "definition:"+strconv.FormatInt(d.ID, 10), map[string]string{"key": d.Key})
	w.WriteHeader(http.StatusNoContent)
}

// getDefaults returns the options a new scan starts from: the built-in
// defaults, or what an admin saved, fully resolved.
func (a *API) getDefaults(w http.ResponseWriter, r *http.Request) {
	saved, err := a.Store.LoadDefaults(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	o, err := saved.Resolve()
	if err != nil { // a saved value that no longer validates: fall back
		o, _ = Options{}.Resolve()
	}
	writeJSON(w, http.StatusOK, o)
}

func (a *API) putDefaults(w http.ResponseWriter, r *http.Request) {
	var o Options
	if !decode(w, r, &o) {
		return
	}
	resolved, err := o.Resolve()
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := a.Store.SaveDefaults(r.Context(), resolved); err != nil {
		internalError(w, err)
		return
	}
	a.audit(r, "discovery.defaults.update", "discovery:defaults", resolved)
	writeJSON(w, http.StatusOK, resolved)
}

// ScanRequest starts discovery on several servers at once.
type ScanRequest struct {
	DefinitionIDs []int64  `json:"definition_ids"`
	ServerIDs     []int64  `json:"server_ids"`
	GroupIDs      []int64  `json:"group_ids"`
	Options       *Options `json:"options"` // nil: the saved defaults
}

// SkippedServer is a target that got no job, and why.
type SkippedServer struct {
	ServerID int64  `json:"server_id"`
	Name     string `json:"name"`
	Reason   string `json:"reason"`
}

func (a *API) startScans(w http.ResponseWriter, r *http.Request) {
	var req ScanRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.DefinitionIDs) == 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "choose at least one thing to look for")
		return
	}
	if len(req.ServerIDs) == 0 && len(req.GroupIDs) == 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "choose at least one server or group")
		return
	}
	defs, err := a.Store.GetDefinitions(r.Context(), req.DefinitionIDs)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(defs) != len(uniq(req.DefinitionIDs)) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "unknown definition id")
		return
	}
	var base Options
	if req.Options != nil {
		base = *req.Options
	} else if base, err = a.Store.LoadDefaults(r.Context()); err != nil {
		internalError(w, err)
		return
	}
	opts, err := base.Resolve()
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	all, err := a.ListServers(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	p, _ := auth.FromContext(r.Context())
	var targets []model.Server
	for _, s := range all {
		inGroup := false
		for _, g := range s.GroupIDs {
			if slices.Contains(req.GroupIDs, g) {
				inGroup = true
			}
		}
		if inGroup || slices.Contains(req.ServerIDs, s.ID) {
			targets = append(targets, s)
		}
	}
	params, _ := json.Marshal(JobParams{DefinitionIDs: uniq(req.DefinitionIDs), Options: opts})
	jobs := []model.Job{}
	skipped := []SkippedServer{}
	for _, s := range targets {
		skip := func(why string) { skipped = append(skipped, SkippedServer{ServerID: s.ID, Name: s.Name, Reason: why}) }
		switch {
		case !p.CanOnServer(model.RoleOperator, s.GroupIDs):
			skip("you need the operator role on this server")
			continue
		case s.OSFamily == "":
			skip("OS not known yet: run a scan first")
			continue
		}
		applies := false
		for _, d := range defs {
			applies = applies || d.AppliesTo(s.OSFamily)
		}
		if !applies {
			skip("none of the chosen items exist for " + s.OSFamily)
			continue
		}
		job, err := a.Enqueue(r.Context(), model.Job{Kind: JobKind, ServerID: s.ID, Status: model.JobQueued,
			Params: params, RequestedBy: p.Username})
		if errors.Is(err, store.ErrConflict) {
			skip("the server already has an active job")
			continue
		} else if err != nil {
			internalError(w, err)
			return
		}
		jobs = append(jobs, job)
	}
	a.audit(r, "discovery.scan", "discovery", map[string]any{"definitions": uniq(req.DefinitionIDs),
		"servers": len(jobs), "skipped": len(skipped)})
	writeJSON(w, http.StatusAccepted, map[string]any{"jobs": jobs, "skipped": skipped})
}

func (a *API) serverFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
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
	items, err := a.Store.ListFindings(r.Context(), id)
	if err != nil {
		internalError(w, err)
		return
	}
	body := map[string]any{"items": items, "last_scan": nil}
	if m, err := a.Store.LastScan(r.Context(), id); err == nil {
		body["last_scan"] = m
	} else if !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func uniq(ids []int64) []int64 {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

func (a *API) loadDef(w http.ResponseWriter, r *http.Request) (Definition, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return Definition{}, false
	}
	d, err := a.Store.GetDefinition(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return d, false
	}
	return d, true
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
	dec.DisallowUnknownFields()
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

func internalError(w http.ResponseWriter, err error) {
	slog.Error("discovery api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}

// ---------------------------------------------------------------------
// CVE feed

func minCVSSParam(r *http.Request) (float64, bool) {
	v := r.URL.Query().Get("min_cvss")
	if v == "" {
		return DefaultMinCVSS, true
	}
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil && f >= 0 && f <= 10
}

func (a *API) cveStatus(w http.ResponseWriter, r *http.Request) {
	st, err := a.Store.Status(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	st.Running = a.CVE != nil && a.CVE.Running()
	writeJSON(w, http.StatusOK, st)
}

// cveSync starts a download from NVD and CISA in the background.
func (a *API) cveSync(w http.ResponseWriter, r *http.Request) {
	if a.CVE == nil {
		auth.WriteError(w, http.StatusNotImplemented, "not_implemented", "feed download is not configured")
		return
	}
	min, ok := minCVSSParam(r)
	if !ok {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "min_cvss must be 0-10")
		return
	}
	if !a.CVE.Start(min, nil) {
		auth.WriteError(w, http.StatusConflict, "conflict", "an update is already running")
		return
	}
	a.audit(r, "discovery.cve.sync", "discovery:cve", map[string]float64{"min_cvss": min})
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

// cveImport reads an NVD API 2.0 file or the CISA KEV catalog from the
// request body, for servers that cannot reach the internet.
func (a *API) cveImport(w http.ResponseWriter, r *http.Request) {
	min, ok := minCVSSParam(r)
	if !ok {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "min_cvss must be 0-10")
		return
	}
	res, err := a.Store.ImportFeed(r.Context(), http.MaxBytesReader(w, r.Body, 2<<30), min)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "import failed: "+err.Error())
		return
	}
	if err := a.Store.RecomputeRisk(r.Context(), nil); err != nil {
		internalError(w, err)
		return
	}
	a.audit(r, "discovery.cve.import", "discovery:cve", res)
	writeJSON(w, http.StatusOK, res)
}

func (a *API) cveSuggestions(w http.ResponseWriter, r *http.Request) {
	min, ok := minCVSSParam(r)
	years, err := strconv.Atoi(r.URL.Query().Get("years"))
	if err != nil || years < 1 || years > 30 {
		years = 2
	}
	if !ok {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "min_cvss must be 0-10")
		return
	}
	items, err := a.Store.Suggestions(r.Context(), years, min, 100)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "years": years, "min_cvss": min})
}

func (a *API) cveList(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("definition_id"), 10, 64)
	v := r.URL.Query().Get("version")
	if err != nil || id <= 0 || v == "" {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "definition_id and version are required")
		return
	}
	items, err := a.Store.CVEsFor(r.Context(), id, v)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
