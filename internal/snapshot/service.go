package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// ErrNoTarget means the server has no snapshot target configured, so the
// orchestrator should skip the snapshot step (or fail, by policy).
var ErrNoTarget = errors.New("server has no snapshot target")

// ServerGetter is the one core-store method the service needs.
// store.Store satisfies it.
type ServerGetter interface {
	GetServer(ctx context.Context, id int64) (model.Server, error)
}

// Auditor records audit entries. store.Store satisfies it.
type Auditor interface {
	Audit(ctx context.Context, e model.AuditEntry) error
}

// Service is the entry point for the REST API and the Phase 2 patch
// orchestrator. It owns the flow "load config -> decrypt secret -> build
// provider -> call it -> record the result" so callers never touch
// secrets or provider SDKs directly.
type Service struct {
	Store   Store
	Servers ServerGetter
	Sealer  vault.Sealer
	Auditor Auditor // optional

	// NewProvider builds providers; nil means the package-level New.
	// Tests swap in fakes here.
	NewProvider Constructor
	// Now is the clock; nil means time.Now. Tests pin it.
	Now func() time.Time
	Log *slog.Logger // nil means slog.Default()
	// BackgroundTimeout bounds operations the HTTP API runs in the
	// background (cloud reverts can take tens of minutes). 0 = 2h.
	BackgroundTimeout time.Duration

	wg sync.WaitGroup
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// actor names the caller for audit and requested_by: the logged-in user,
// or "system" for scheduled work such as the pruner and the orchestrator.
func actor(ctx context.Context) string {
	if p, ok := auth.FromContext(ctx); ok && p.Username != "" {
		return p.Username
	}
	return "system"
}

func (s *Service) audit(ctx context.Context, action, target string, details any) {
	if s.Auditor == nil {
		return
	}
	b, _ := json.Marshal(details)
	if err := s.Auditor.Audit(ctx, model.AuditEntry{At: s.now(), Actor: actor(ctx), Action: action, Target: target, Details: b}); err != nil {
		s.log().Warn("snapshot audit failed", "action", action, "err", err)
	}
}

// SealSecret encrypts a provider secret for storage. Empty stays empty
// (ambient credentials).
func (s *Service) SealSecret(ctx context.Context, secret []byte) (ct, wk []byte, err error) {
	if len(secret) == 0 {
		return nil, nil, nil
	}
	return s.Sealer.Seal(ctx, secret)
}

// Provider builds the Provider for a stored config, decrypting its secret.
func (s *Service) Provider(ctx context.Context, providerID int64) (Provider, ProviderConfig, error) {
	cfg, err := s.Store.GetProvider(ctx, providerID)
	if err != nil {
		return nil, cfg, fmt.Errorf("snapshot provider %d: %w", providerID, err)
	}
	var secret []byte
	if cfg.HasSecret {
		ct, wk, err := s.Store.GetProviderSecret(ctx, providerID)
		if err != nil {
			return nil, cfg, err
		}
		if secret, err = s.Sealer.Open(ctx, ct, wk); err != nil {
			return nil, cfg, fmt.Errorf("open provider secret: %w", err)
		}
	}
	build := s.NewProvider
	if build == nil {
		build = New
	}
	p, err := build(cfg, secret)
	return p, cfg, err
}

// TestProvider runs the provider's credential check.
func (s *Service) TestProvider(ctx context.Context, providerID int64) error {
	p, _, err := s.Provider(ctx, providerID)
	if err != nil {
		return err
	}
	return p.Test(ctx)
}

// TargetFor builds the Target for a server from its record and its
// server_snapshot_targets row.
func (s *Service) TargetFor(ctx context.Context, serverID int64) (Target, ServerTarget, error) {
	srv, err := s.Servers.GetServer(ctx, serverID)
	if err != nil {
		return Target{}, ServerTarget{}, err
	}
	eff, err := s.EffectivePolicy(ctx, serverID)
	if err != nil {
		return Target{}, ServerTarget{}, err
	}
	base := Target{ServerID: serverID, Hostname: srv.Name, Address: srv.Address}
	if eff.Mode == ModeNone && forced(ctx) {
		eff.Mode = ModeAuto
	}
	switch eff.Mode {
	case ModeNone:
		return base, ServerTarget{}, ErrDisabled
	case ModeOS:
		osp, err := s.OSProvider(ctx)
		if err != nil {
			return base, ServerTarget{}, err
		}
		base.Method = eff.Method
		return base, ServerTarget{ServerID: serverID, ProviderID: osp.ID}, nil
	case ModeHypervisor:
		st, err := s.Store.GetTarget(ctx, serverID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return base, st, err
		}
		have := err == nil
		if eff.ProviderID != 0 && (!have || st.ProviderID != eff.ProviderID) {
			// The policy names the provider; the server has no (matching)
			// target row, so locate its VM by address / name.
			return base, ServerTarget{ServerID: serverID, ProviderID: eff.ProviderID}, nil
		}
		if !have {
			return base, st, ErrNoTarget
		}
		return targetOf(base, st), st, nil
	}
	// ModeAuto.
	st, err := s.Store.GetTarget(ctx, serverID)
	if errors.Is(err, store.ErrNotFound) {
		// No hypervisor/cloud target: fall back to the OS-level provider
		// if the admin created one. A configured target always wins, even
		// if it later fails to locate the VM: an admin chose it, and
		// silently downgrading to a weaker OS-level snapshot would hide a
		// broken target.
		osp, oerr := s.OSProvider(ctx)
		if oerr != nil {
			return Target{}, st, oerr
		}
		return base, ServerTarget{ServerID: serverID, ProviderID: osp.ID}, nil
	}
	if err != nil {
		return Target{}, st, err
	}
	return targetOf(base, st), st, nil
}

func targetOf(base Target, st ServerTarget) Target {
	base.VMID, base.VMName, base.InstanceUUID = st.VMID, st.VMName, st.InstanceUUID
	base.Region, base.ResourceGroup = st.Region, st.ResourceGroup
	return base
}

// OSProvider returns the OS-level provider config (kind "os"). A unique
// index allows at most one. It returns ErrNoTarget when there is none, so
// callers keep their "no snapshot possible" handling unchanged.
func (s *Service) OSProvider(ctx context.Context) (ProviderConfig, error) {
	ps, err := s.Store.ListProviders(ctx)
	if err != nil {
		return ProviderConfig{}, err
	}
	for _, p := range ps {
		if p.Kind == KindOS {
			return p, nil
		}
	}
	return ProviderConfig{}, ErrNoTarget
}

// LocateServer resolves a server to its VM without taking a snapshot.
// The UI uses it to let an admin confirm a target before relying on it.
func (s *Service) LocateServer(ctx context.Context, serverID int64) (VMRef, error) {
	t, st, err := s.TargetFor(ctx, serverID)
	if err != nil {
		return VMRef{}, err
	}
	p, _, err := s.Provider(ctx, st.ProviderID)
	if err != nil {
		return VMRef{}, err
	}
	return p.Locate(ctx, t)
}

// TakeSnapshot snapshots a server's VM and waits for the provider to
// finish. label is a short human tag such as "pre-patch job 42". This is
// the call the Phase 2 orchestrator makes before installing updates; on
// error a Record with Status failed is still returned when one was
// created, so the caller can link it to the deployment.
func (s *Service) TakeSnapshot(ctx context.Context, serverID int64, label string) (Record, error) {
	rec, err := s.StartSnapshot(ctx, serverID, label)
	if err != nil {
		return rec, err
	}
	return s.FinishSnapshot(ctx, rec)
}

// StartSnapshot validates the request and inserts a "creating" record.
// It is split from FinishSnapshot so the HTTP API can answer 202 at once
// and finish in the background.
func (s *Service) StartSnapshot(ctx context.Context, serverID int64, label string) (Record, error) {
	_, st, err := s.TargetFor(ctx, serverID)
	if err != nil {
		return Record{}, err
	}
	rec, err := s.Store.CreateSnapshot(ctx, Record{
		ServerID: serverID, ProviderID: st.ProviderID, Label: label,
		Status: StatusCreating, RequestedBy: actor(ctx),
	})
	if err != nil {
		return rec, err
	}
	s.audit(ctx, "snapshot.create", "server:"+strconv.FormatInt(serverID, 10), map[string]any{"snapshot_id": rec.ID, "label": label})
	return rec, nil
}

// FinishSnapshot does the provider work for a record from StartSnapshot.
func (s *Service) FinishSnapshot(ctx context.Context, rec Record) (Record, error) {
	ref, err := s.takeSnapshot(ctx, rec)
	if err != nil {
		rec.Status, rec.Error = StatusFailed, err.Error()
		if ref.ID != "" || len(ref.Disks) > 0 {
			rec.Ref = &ref // partial snapshot: keep it so it can be deleted
		}
	} else {
		rec.Status, rec.Error, rec.Ref = StatusReady, "", &ref
	}
	if uerr := s.Store.UpdateSnapshot(context.WithoutCancel(ctx), rec); uerr != nil {
		return rec, errors.Join(err, uerr)
	}
	return rec, err
}

func (s *Service) takeSnapshot(ctx context.Context, rec Record) (SnapshotRef, error) {
	t, _, err := s.TargetFor(ctx, rec.ServerID)
	if err != nil {
		return SnapshotRef{}, err
	}
	p, cfg, err := s.Provider(ctx, rec.ProviderID)
	if err != nil {
		return SnapshotRef{}, err
	}
	vm, err := p.Locate(ctx, t)
	if err != nil {
		return SnapshotRef{}, fmt.Errorf("locate vm: %w", err)
	}
	// Providers' settings may carry "quiesce": read it leniently here so
	// every kind gets the same knob without each re-implementing it.
	var common struct {
		Quiesce bool `json:"quiesce"`
	}
	_ = json.Unmarshal(cfg.Settings, &common)
	name := SnapshotName(t.Hostname, rec.Label, rec.ID, s.now())
	return p.Snapshot(ctx, vm, name, Options{
		Quiesce:     common.Quiesce,
		Description: fmt.Sprintf("Patchwright snapshot %d of server %s (%s), requested by %s", rec.ID, t.Hostname, rec.Label, rec.RequestedBy),
		Tags: map[string]string{
			"patchwright:snapshot-id": strconv.FormatInt(rec.ID, 10),
			"patchwright:server-id":   strconv.FormatInt(rec.ServerID, 10),
			"patchwright:label":       rec.Label,
		},
	})
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SnapshotName builds a provider-side name that is unique, readable in a
// vendor console, and safe for the strictest provider (Azure resource
// names: letters, digits, '.', '_', '-', max 80 chars).
func SnapshotName(hostname, label string, id int64, at time.Time) string {
	host := strings.Trim(unsafeName.ReplaceAllString(hostname, "-"), "-.")
	lbl := strings.Trim(unsafeName.ReplaceAllString(label, "-"), "-.")
	if len(host) > 30 {
		host = host[:30]
	}
	if len(lbl) > 20 {
		lbl = lbl[:20]
	}
	parts := []string{"pw", strconv.FormatInt(id, 10), host}
	if lbl != "" {
		parts = append(parts, lbl)
	}
	parts = append(parts, at.UTC().Format("20060102T150405Z"))
	return strings.Join(parts, "-")
}

// RevertSnapshot puts the server's VM back to a snapshot and waits. The
// orchestrator calls it when post-patch validation fails. A failed revert
// leaves the record "ready" (the snapshot still exists) with Error set.
func (s *Service) RevertSnapshot(ctx context.Context, snapshotID int64) error {
	rec, err := s.beginRevert(ctx, snapshotID)
	if err != nil {
		return err
	}
	return s.finishRevert(ctx, rec)
}

func (s *Service) beginRevert(ctx context.Context, id int64) (Record, error) {
	rec, err := s.Store.GetSnapshot(ctx, id)
	if err != nil {
		return rec, err
	}
	if rec.Ref == nil {
		return rec, fmt.Errorf("%w: snapshot %d was never taken", store.ErrConflict, id)
	}
	if err := s.Store.SetSnapshotStatus(ctx, id, []Status{StatusReady, StatusReverted}, StatusReverting); err != nil {
		return rec, fmt.Errorf("snapshot %d is %s: %w", id, rec.Status, err)
	}
	s.audit(ctx, "snapshot.revert", "server:"+strconv.FormatInt(rec.ServerID, 10), map[string]any{"snapshot_id": id})
	return rec, nil
}

func (s *Service) finishRevert(ctx context.Context, rec Record) error {
	err := func() error {
		p, _, err := s.Provider(ctx, rec.ProviderID)
		if err != nil {
			return err
		}
		return p.Revert(ctx, *rec.Ref)
	}()
	if err != nil {
		rec.Status, rec.Error = StatusReady, "revert failed: "+err.Error()
	} else {
		now := s.now()
		rec.Status, rec.Error, rec.RevertedAt = StatusReverted, "", &now
	}
	if uerr := s.Store.UpdateSnapshot(context.WithoutCancel(ctx), rec); uerr != nil {
		return errors.Join(err, uerr)
	}
	return err
}

// DeleteSnapshot removes a snapshot at the provider and marks the record
// deleted. A record without a provider-side snapshot is just marked.
func (s *Service) DeleteSnapshot(ctx context.Context, snapshotID int64) error {
	rec, err := s.beginDelete(ctx, snapshotID)
	if err != nil {
		return err
	}
	return s.finishDelete(ctx, rec)
}

func (s *Service) beginDelete(ctx context.Context, id int64) (Record, error) {
	rec, err := s.Store.GetSnapshot(ctx, id)
	if err != nil {
		return rec, err
	}
	if err := s.Store.SetSnapshotStatus(ctx, id, []Status{StatusReady, StatusReverted, StatusFailed}, StatusDeleting); err != nil {
		return rec, fmt.Errorf("snapshot %d is %s: %w", id, rec.Status, err)
	}
	s.audit(ctx, "snapshot.delete", "server:"+strconv.FormatInt(rec.ServerID, 10), map[string]any{"snapshot_id": id})
	return rec, nil
}

func (s *Service) finishDelete(ctx context.Context, rec Record) error {
	prev := rec.Status
	var err error
	if rec.Ref != nil {
		var p Provider
		if p, _, err = s.Provider(ctx, rec.ProviderID); err == nil {
			err = p.Delete(ctx, *rec.Ref)
		}
	}
	if err != nil {
		rec.Status, rec.Error = prev, "delete failed: "+err.Error()
	} else {
		now := s.now()
		rec.Status, rec.Error, rec.DeletedAt = StatusDeleted, "", &now
	}
	if uerr := s.Store.UpdateSnapshot(context.WithoutCancel(ctx), rec); uerr != nil {
		return errors.Join(err, uerr)
	}
	return err
}

// Prune deletes every snapshot older than its provider's retention_hours.
// Snapshots cost money (clouds) or slow the VM down (vSphere delta disks
// grow with every write), so they must not pile up. It keeps going after
// a failure and returns how many were deleted plus the joined errors.
func (s *Service) Prune(ctx context.Context) (int, error) {
	recs, err := s.Store.ListExpiredSnapshots(ctx, s.now())
	if err != nil {
		return 0, err
	}
	var errs []error
	n := 0
	for _, r := range recs {
		if err := s.DeleteSnapshot(ctx, r.ID); err != nil {
			errs = append(errs, fmt.Errorf("snapshot %d: %w", r.ID, err))
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// RunPruner calls Prune every interval until ctx ends. Run it in one
// goroutine from the server binary (or from a River periodic job).
func (s *Service) RunPruner(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n, err := s.Prune(ctx)
		if n > 0 || err != nil {
			s.log().Info("snapshot pruner", "deleted", n, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// background runs fn detached from the HTTP request (which ends long
// before a cloud revert does) but keeps the request's values, so the
// principal still shows up in audit entries.
func (s *Service) background(ctx context.Context, what string, fn func(ctx context.Context) error) {
	timeout := s.BackgroundTimeout
	if timeout <= 0 {
		timeout = 2 * time.Hour
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		if err := fn(ctx); err != nil {
			s.log().Warn("snapshot background operation failed", "op", what, "err", err)
		}
	}()
}

// Wait blocks until background operations started by the HTTP API end.
// Call it on shutdown, and in tests.
func (s *Service) Wait() { s.wg.Wait() }
