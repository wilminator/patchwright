package cveindex

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// API serves:
//
//	GET  /api/v1/servers/{id}/cves   CVEs affecting a server's installed packages (viewer)
//	GET  /api/v1/cve-sync            advisory import status (viewer)
//	POST /api/v1/cve-sync            import now: body {"ecosystems": ["Ubuntu:24.04:LTS"], "exploit_db": true, "msrc_months": 12} (admin)
type API struct {
	Svc          *Service
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	ListPackages func(ctx context.Context, serverID int64, q string) ([]model.Package, error)
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	mux.Handle("GET /api/v1/servers/{id}/cves", auth.RequireAny(model.RoleViewer, h(a.serverCVEs)))
	mux.Handle("GET /api/v1/cve-sync", auth.RequireAny(model.RoleViewer, h(a.status)))
	mux.Handle("POST /api/v1/cve-sync", auth.Require(model.RoleAdmin, h(a.sync)))
}

func (a *API) serverCVEs(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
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
	items, err := a.Svc.ForServer(r.Context(), srv, pkgs)
	if err != nil {
		fail(w, err)
		return
	}
	// Fetch details for CVEs we have none for, in the background, so the
	// next request shows scores and descriptions.
	var missing []string
	for _, c := range items {
		if c.Description == "" && c.CVSS == 0 {
			missing = append(missing, c.CVE)
		}
	}
	if len(missing) > 0 {
		if len(missing) > 200 {
			missing = missing[:200]
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			a.Svc.Enrich(ctx, missing)
		}()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "details_pending": len(missing)})
}

func (a *API) status(w http.ResponseWriter, r *http.Request) {
	items, err := a.Svc.Store.SyncStatuses(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) sync(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ecosystems []string `json:"ecosystems"`
		ExploitDB  bool     `json:"exploit_db"`
		MSRC       int      `json:"msrc_months"` // sync this many recent months of Microsoft CVE data
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil || (len(in.Ecosystems) == 0 && !in.ExploitDB && in.MSRC <= 0) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "give ecosystems (for example [\"Ubuntu:24.04:LTS\"]) and/or exploit_db: true")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		if len(in.Ecosystems) > 0 {
			if err := a.Svc.SyncAdvisories(ctx, in.Ecosystems); err != nil {
				slog.Warn("cve advisory sync failed", "err", err)
			}
		}
		if in.MSRC > 0 {
			if n, err := a.Svc.SyncMSRC(ctx, RecentMonths(time.Now(), min(in.MSRC, 36))); err != nil {
				slog.Warn("MSRC sync failed", "err", err)
			} else {
				slog.Info("MSRC data updated", "months", n)
			}
		}
		if in.ExploitDB {
			if n, err := a.Svc.SyncExploitDB(ctx); err != nil {
				slog.Warn("exploit index sync failed", "err", err)
			} else {
				slog.Info("exploit index updated", "links", n)
			}
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "syncing"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	if err == store.ErrNotFound {
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	slog.Error("cve api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}
