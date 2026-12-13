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
