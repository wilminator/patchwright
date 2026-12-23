package directscan

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// API serves:
//
//	GET  /api/v1/servers/{id}/direct-scan  newest result (viewer)
//	POST /api/v1/servers/{id}/direct-scan  queue a direct scan job (operator)
type API struct {
	Store        *Store
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	Enqueue      func(ctx context.Context, j model.Job) (model.Job, error)
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	mux.Handle("GET /api/v1/servers/{id}/direct-scan", auth.RequireAny(model.RoleViewer, h(a.get)))
	mux.Handle("POST /api/v1/servers/{id}/direct-scan", auth.RequireAny(model.RoleOperator, h(a.start)))
}

func (a *API) server(w http.ResponseWriter, r *http.Request, role model.Role) (model.Server, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return model.Server{}, false
	}
	srv, err := a.ServerLookup(r.Context(), id)
	if err != nil {
		fail(w, err)
		return srv, false
	}
	if p, _ := auth.FromContext(r.Context()); !p.CanOnServer(role, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return srv, false
	}
	return srv, true
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.server(w, r, model.RoleViewer)
	if !ok {
		return
	}
	res, err := a.Store.Get(r.Context(), srv.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"result": nil})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (a *API) start(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.server(w, r, model.RoleOperator)
	if !ok {
		return
	}
	if srv.OSFamily != "linux" && srv.OSFamily != "windows" {
		auth.WriteError(w, http.StatusConflict, "conflict", "server OS is unknown: run a scan first")
		return
	}
	p, _ := auth.FromContext(r.Context())
	j, err := a.Enqueue(r.Context(), model.Job{Kind: JobKind, ServerID: srv.ID, Params: json.RawMessage("{}"), RequestedBy: p.Username})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			auth.WriteError(w, http.StatusConflict, "conflict", "server already has a queued or running job that changes it")
			return
		}
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	slog.Error("direct scan api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}
