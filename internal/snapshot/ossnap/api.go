package ossnap

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/store"
)

// API serves GET /api/v1/servers/{id}/os-snapshot/capabilities: what
// OS-level protection a server has, without changing anything on it.
// Operators use it to see, before a patch window, whether a physical
// server would get a real rollback or only a package-level one.
type API struct {
	Snapshots *snapshot.Service // OS provider settings + server lookup
	Conn      Connector
}

// CapabilitiesResponse is the endpoint's body.
type CapabilitiesResponse struct {
	Capabilities
	// ProviderConfigured is false when no "os" provider exists yet: the
	// probe still runs (with default settings) so an admin can see what
	// they would get, but no snapshot will be taken until one is created.
	ProviderConfigured bool `json:"provider_configured"`
	// HasTarget is true when the server has a hypervisor/cloud target,
	// which deployments use instead of an OS-level snapshot.
	HasTarget bool `json:"has_target"`
}

// Routes registers the endpoint. Probing runs commands on the server, so
// it needs operator rights on that server (group-scoped like other
// per-server actions).
func (a *API) Routes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/servers/{id}/os-snapshot/capabilities", auth.RequireAny(model.RoleOperator, http.HandlerFunc(a.capabilities)))
}

func (a *API) capabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	srv, err := a.Snapshots.Servers.GetServer(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if p, _ := auth.FromContext(ctx); !p.CanOnServer(model.RoleOperator, srv.GroupIDs) {
		auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role operator on this server")
		return
	}
	resp := CapabilitiesResponse{}
	cfg, err := a.Snapshots.OSProvider(ctx)
	switch {
	case err == nil:
		resp.ProviderConfigured = true
	case errors.Is(err, snapshot.ErrNoTarget):
		cfg = snapshot.ProviderConfig{Kind: Kind}
	default:
		writeErr(w, err)
		return
	}
	if _, err := a.Snapshots.Store.GetTarget(ctx, id); err == nil {
		resp.HasTarget = true
	} else if !errors.Is(err, store.ErrNotFound) {
		writeErr(w, err)
		return
	}
	p, err := New(cfg, a.Conn)
	if err != nil {
		writeErr(w, err)
		return
	}
	caps, err := p.Probe(ctx, id)
	if err != nil {
		// The server could not be reached or examined: a normal answer
		// for the UI (like provider tests), not an API failure.
		auth.WriteError(w, http.StatusBadGateway, "probe_failed", err.Error())
		return
	}
	// The OS probe only knows what the host can do by itself. Whether a
	// deployment will actually use it depends on the server's target, so
	// say how the two combine: a target always wins, and is the only way
	// to get full rollback on a host such as XFS without LVM.
	switch {
	case resp.HasTarget:
		caps.note("this server has a hypervisor/cloud snapshot target: deployments snapshot through it (full disk rollback) and do not use the os provider")
	case caps.Best == nil || !caps.Best.FullRollback:
		caps.note("no full rollback is possible from inside the OS. Add a hypervisor/cloud snapshot target for this server (aws, azure, vmware, ...) to get a full disk snapshot; deployments prefer a target automatically")
	}
	resp.Capabilities = caps
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		auth.WriteError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	auth.WriteError(w, http.StatusInternalServerError, "internal", err.Error())
}
