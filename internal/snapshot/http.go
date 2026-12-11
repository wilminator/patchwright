package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Routes registers the snapshot REST endpoints (docs/snapshots.md) on mux
// under /api/v1. It assumes the session middleware has already put the
// principal in the request context.
//
// Provider and target management is admin-only because it handles cloud
// credentials. Taking and reverting snapshots is operator work and is
// checked per server, so a group-scoped operator can act on their own
// servers only.
func (s *Service) Routes(mux *http.ServeMux) {
	const p = "/api/v1"
	admin := func(h http.HandlerFunc) http.Handler { return auth.Require(model.RoleAdmin, h) }
	anyRole := func(r model.Role, h http.HandlerFunc) http.Handler { return auth.RequireAny(r, h) }

	mux.Handle("GET "+p+"/snapshot-providers", admin(s.listProviders))
	mux.Handle("POST "+p+"/snapshot-providers", admin(s.createProvider))
	mux.Handle("GET "+p+"/snapshot-providers/{id}", admin(s.getProvider))
	mux.Handle("PATCH "+p+"/snapshot-providers/{id}", admin(s.patchProvider))
	mux.Handle("DELETE "+p+"/snapshot-providers/{id}", admin(s.deleteProvider))
	mux.Handle("POST "+p+"/snapshot-providers/{id}/test", admin(s.testProvider))

	mux.Handle("GET "+p+"/servers/{id}/snapshot-target", admin(s.getTarget))
	mux.Handle("PUT "+p+"/servers/{id}/snapshot-target", admin(s.putTarget))
	mux.Handle("DELETE "+p+"/servers/{id}/snapshot-target", admin(s.deleteTarget))
	mux.Handle("POST "+p+"/servers/{id}/snapshot-target/locate", admin(s.locateTarget))

	mux.Handle("GET "+p+"/servers/{id}/snapshot-policy", admin(s.getServerPolicy))
	mux.Handle("PUT "+p+"/servers/{id}/snapshot-policy", admin(s.putServerPolicy))
	mux.Handle("DELETE "+p+"/servers/{id}/snapshot-policy", admin(s.deleteServerPolicy))
	mux.Handle("GET "+p+"/groups/{id}/snapshot-policy", admin(s.getGroupPolicy))
	mux.Handle("PUT "+p+"/groups/{id}/snapshot-policy", admin(s.putGroupPolicy))
	mux.Handle("DELETE "+p+"/groups/{id}/snapshot-policy", admin(s.deleteGroupPolicy))

	mux.Handle("GET "+p+"/servers/{id}/snapshots", anyRole(model.RoleViewer, s.listSnapshots))
	mux.Handle("POST "+p+"/servers/{id}/snapshots", anyRole(model.RoleOperator, s.takeSnapshotHTTP))
	mux.Handle("GET "+p+"/snapshots/{id}", anyRole(model.RoleViewer, s.getSnapshot))
	mux.Handle("POST "+p+"/snapshots/{id}/revert", anyRole(model.RoleOperator, s.revertSnapshotHTTP))
	mux.Handle("DELETE "+p+"/snapshots/{id}", admin(s.deleteSnapshotHTTP))
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// badRequest marks an error as the caller's fault (400).
type badRequest struct{ error }

func writeErr(w http.ResponseWriter, err error) {
	var br badRequest
	switch {
	case errors.As(err, &br), errors.Is(err, ErrUnknownKind):
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrConflict), errors.Is(err, ErrNoTarget), errors.Is(err, ErrDisabled):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		auth.WriteError(w, http.StatusInternalServerError, "internal", err.Error())
	}
}

// canOnServer applies the per-server group check. A snapshot whose server
// was deleted (serverID 0) needs a global role.
func (s *Service) canOnServer(ctx context.Context, w http.ResponseWriter, role model.Role, serverID int64) bool {
	p, _ := auth.FromContext(ctx)
	if p.Has(role) {
		return true
	}
	if serverID != 0 {
		srv, err := s.Servers.GetServer(ctx, serverID)
		if err != nil {
			writeErr(w, err)
			return false
		}
		if p.CanOnServer(role, srv.GroupIDs) {
			return true
		}
	}
	auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(role)+" on this server")
	return false
}

// ---- providers ----

// providerInput is the POST/PATCH body. Secret is the kind-specific JSON
// secret (docs/snapshots.md); it is write-only and never returned.
type providerInput struct {
	Name           *string          `json:"name"`
	Kind           *string          `json:"kind"`
	Settings       *json.RawMessage `json:"settings"`
	RetentionHours *int             `json:"retention_hours"`
	Secret         *json.RawMessage `json:"secret"`
}

func (s *Service) listProviders(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Store.ListProviders(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ps, "kinds": Kinds()})
}

func (s *Service) getProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.Store.GetProvider(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// validate builds the provider once so bad settings or a malformed secret
// are rejected at save time instead of at 2 a.m. during a patch window.
func (s *Service) validate(cfg ProviderConfig, secret []byte) error {
	if strings.TrimSpace(cfg.Name) == "" {
		return badRequest{errors.New("name is required")}
	}
	if cfg.RetentionHours < 0 {
		return badRequest{errors.New("retention_hours must be >= 0")}
	}
	build := s.NewProvider
	if build == nil {
		build = New
	}
	if _, err := build(cfg, secret); err != nil {
		if errors.Is(err, ErrUnknownKind) {
			return err
		}
		return badRequest{err}
	}
	return nil
}

// secretBytes treats a missing secret, null and {} as "no secret" so an
// admin can switch a cloud provider to ambient credentials with "secret": {}.
func secretBytes(raw *json.RawMessage) []byte {
	if raw == nil || len(*raw) == 0 || string(*raw) == "null" || strings.ReplaceAll(string(*raw), " ", "") == "{}" {
		return nil
	}
	return *raw
}

func (s *Service) createProvider(w http.ResponseWriter, r *http.Request) {
	var in providerInput
	if !decodeBody(w, r, &in) {
		return
	}
	var cfg ProviderConfig
	if in.Name != nil {
		cfg.Name = *in.Name
	}
	if in.Kind != nil {
		cfg.Kind = *in.Kind
	}
	if in.Settings != nil {
		cfg.Settings = *in.Settings
	}
	if in.RetentionHours != nil {
		cfg.RetentionHours = *in.RetentionHours
	}
	secret := secretBytes(in.Secret)
	if err := s.validate(cfg, secret); err != nil {
		writeErr(w, err)
		return
	}
	ct, wk, err := s.SealSecret(r.Context(), secret)
	if err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.Store.CreateProvider(r.Context(), cfg, ct, wk)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r.Context(), "snapshot_provider.create", "snapshot_provider:"+strconv.FormatInt(out.ID, 10), map[string]any{"name": out.Name, "kind": out.Kind})
	writeJSON(w, http.StatusCreated, out)
}

func (s *Service) patchProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in providerInput
	if !decodeBody(w, r, &in) {
		return
	}
	ctx := r.Context()
	cfg, err := s.Store.GetProvider(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if in.Kind != nil && *in.Kind != cfg.Kind {
		writeErr(w, badRequest{errors.New("kind cannot be changed; create a new provider")})
		return
	}
	if in.Name != nil {
		cfg.Name = *in.Name
	}
	if in.Settings != nil {
		cfg.Settings = *in.Settings
	}
	if in.RetentionHours != nil {
		cfg.RetentionHours = *in.RetentionHours
	}
	// Validate with the new secret if one was sent, else the stored one.
	var secret []byte
	if in.Secret != nil {
		secret = secretBytes(in.Secret)
	} else if cfg.HasSecret {
		ct, wk, err := s.Store.GetProviderSecret(ctx, id)
		if err == nil {
			secret, err = s.Sealer.Open(ctx, ct, wk)
		}
		if err != nil {
			writeErr(w, err)
			return
		}
	}
	if err := s.validate(cfg, secret); err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.Store.UpdateProvider(ctx, cfg)
	if err != nil {
		writeErr(w, err)
		return
	}
	if in.Secret != nil {
		ct, wk, err := s.SealSecret(ctx, secret)
		if err == nil {
			err = s.Store.UpdateProviderSecret(ctx, id, ct, wk)
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		out.HasSecret = len(secret) > 0
	}
	s.audit(ctx, "snapshot_provider.update", "snapshot_provider:"+strconv.FormatInt(id, 10), map[string]any{"secret_changed": in.Secret != nil})
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) deleteProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteProvider(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r.Context(), "snapshot_provider.delete", "snapshot_provider:"+strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) testProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.Store.GetProvider(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	// A failed check is a normal answer (200 with ok=false), not an API
	// error: the UI shows the message next to the provider.
	if err := s.TestProvider(r.Context(), id); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- targets ----

func (s *Service) getTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	t, err := s.Store.GetTarget(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Service) putTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in ServerTarget
	if !decodeBody(w, r, &in) {
		return
	}
	ctx := r.Context()
	if _, err := s.Servers.GetServer(ctx, id); err != nil {
		writeErr(w, err)
		return
	}
	if _, err := s.Store.GetProvider(ctx, in.ProviderID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = badRequest{errors.New("provider_id does not exist")}
		}
		writeErr(w, err)
		return
	}
	in.ServerID = id
	out, err := s.Store.PutTarget(ctx, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(ctx, "snapshot_target.update", "server:"+strconv.FormatInt(id, 10), out)
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) deleteTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteTarget(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// locateTarget lets an admin check that the target resolves to exactly
// one VM before a patch window depends on it.
func (s *Service) locateTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	vm, err := s.LocateServer(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrVMNotFound) || errors.Is(err, ErrAmbiguous) {
			err = badRequest{err}
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vm)
}

// ---- snapshots ----

func (s *Service) listSnapshots(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.canOnServer(r.Context(), w, model.RoleViewer, id) {
		return
	}
	recs, err := s.Store.ListSnapshots(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": recs})
}

func (s *Service) getSnapshot(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rec, err := s.Store.GetSnapshot(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !s.canOnServer(r.Context(), w, model.RoleViewer, rec.ServerID) {
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// takeSnapshotHTTP answers 202 with the "creating" record and finishes in
// the background; clients poll GET /snapshots/{id}.
func (s *Service) takeSnapshotHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok || !s.canOnServer(r.Context(), w, model.RoleOperator, id) {
		return
	}
	var in struct {
		Label string `json:"label"`
	}
	if r.ContentLength != 0 && !decodeBody(w, r, &in) {
		return
	}
	if in.Label == "" {
		in.Label = "manual"
	}
	rec, err := s.StartSnapshot(r.Context(), id, in.Label)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.background(r.Context(), "snapshot", func(ctx context.Context) error {
		_, err := s.FinishSnapshot(ctx, rec)
		return err
	})
	writeJSON(w, http.StatusAccepted, rec)
}

func (s *Service) revertSnapshotHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rec, err := s.Store.GetSnapshot(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !s.canOnServer(r.Context(), w, model.RoleOperator, rec.ServerID) {
		return
	}
	rec, err = s.beginRevert(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	// Hand the goroutine its own copy: rec is modified below for the
	// response, and sharing it would be a data race.
	job := rec
	s.background(r.Context(), "revert", func(ctx context.Context) error { return s.finishRevert(ctx, job) })
	rec.Status = StatusReverting
	writeJSON(w, http.StatusAccepted, rec)
}

func (s *Service) deleteSnapshotHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rec, err := s.beginDelete(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	job := rec // copy for the goroutine; see revertSnapshotHTTP
	s.background(r.Context(), "delete", func(ctx context.Context) error { return s.finishDelete(ctx, job) })
	rec.Status = StatusDeleting
	writeJSON(w, http.StatusAccepted, rec)
}
