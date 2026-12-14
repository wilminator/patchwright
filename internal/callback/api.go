package callback

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// API lets admins choose, per server, whether reboots use the callback.
type API struct {
	S     *Service
	Audit func(ctx context.Context, e model.AuditEntry) error
	// ServerLookup loads a server so its group scope can be checked. A
	// group-scoped role only reaches the servers in that group.
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
}

// allowed checks that the caller holds role on server id and answers the
// request itself when not (404 for a server they cannot see, 403 when they
// can see it but lack the role). Without a lookup only global roles pass.
func (a *API) allowed(w http.ResponseWriter, r *http.Request, id int64, role model.Role) bool {
	p, _ := auth.FromContext(r.Context())
	if p.Has(role) {
		return true
	}
	if a.ServerLookup != nil {
		if srv, err := a.ServerLookup(r.Context(), id); err == nil {
			if p.CanOnServer(role, srv.GroupIDs) {
				return true
			}
			if p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
				auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(role)+" on this server")
				return false
			}
		}
	}
	auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
	return false
}

// ServerChoice is the body of the per-server endpoints.
type ServerChoice struct {
	// Mode is default (follow the global setting), on or off.
	Mode string `json:"mode"`
	// Effective is what a reboot would do right now.
	Effective bool `json:"effective"`
	// Available is false when PATCHWRIGHT_PUBLIC_URL is not https, so no
	// script could report back.
	Available bool `json:"available"`
}

// Routes registers GET and PUT /api/v1/servers/{id}/reboot-callback.
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/servers/{id}/reboot-callback", auth.RequireAny(model.RoleViewer, http.HandlerFunc(a.get)))
	mux.Handle("PUT /api/v1/servers/{id}/reboot-callback", auth.RequireAny(model.RoleAdmin, http.HandlerFunc(a.put)))
}

func (a *API) choice(ctx context.Context, id int64) (ServerChoice, error) {
	m, err := a.S.ServerMode(ctx, id)
	if err != nil {
		return ServerChoice{}, err
	}
	return ServerChoice{Mode: m, Effective: a.S.IsEnabled(ctx, id), Available: a.S.urlOK()}, nil
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "bad server id")
		return
	}
	if !a.allowed(w, r, id, model.RoleViewer) {
		return
	}
	c, err := a.choice(r.Context(), id)
	if err != nil {
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, c)
}

func (a *API) put(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var in ServerChoice
	if err != nil || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid request")
		return
	}
	if !a.allowed(w, r, id, model.RoleAdmin) {
		return
	}
	if err := a.S.SetServerMode(r.Context(), id, in.Mode); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if a.Audit != nil {
		p, _ := auth.FromContext(r.Context())
		_ = a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: "server.reboot_callback", Target: "server:" + r.PathValue("id"), Details: []byte(`{"mode":"` + in.Mode + `"}`)})
	}
	c, err := a.choice(r.Context(), id)
	if err != nil {
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	writeJSON(w, c)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
