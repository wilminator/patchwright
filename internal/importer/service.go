package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// CoreStore is the part of store.Store the importer uses. store.Store
// satisfies it; tests can pass a smaller fake.
type CoreStore interface {
	ListServers(ctx context.Context, f store.ServerFilter) ([]model.Server, error)
	GetServer(ctx context.Context, id int64) (model.Server, error)
	CreateServer(ctx context.Context, s model.Server) (model.Server, error)
	UpdateServer(ctx context.Context, s model.Server) (model.Server, error)
	ListGroups(ctx context.Context) ([]model.Group, error)
	CreateGroup(ctx context.Context, g model.Group) (model.Group, error)
	ListCredentials(ctx context.Context) ([]model.Credential, error)
	GetCredential(ctx context.Context, id int64) (model.Credential, error)
	GetCredentialSecret(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error)
	Audit(ctx context.Context, e model.AuditEntry) error
}

// SnapshotStore is the part of snapshot.Store the importer uses: provider
// configs (cloud endpoints and sealed secrets) and per-server targets.
// snapshot.Store satisfies it. Optional: without it cloud sources and
// snapshot target mapping are unavailable.
type SnapshotStore interface {
	GetProvider(ctx context.Context, id int64) (snapshot.ProviderConfig, error)
	GetProviderSecret(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error)
	GetTarget(ctx context.Context, serverID int64) (snapshot.ServerTarget, error)
	PutTarget(ctx context.Context, t snapshot.ServerTarget) (snapshot.ServerTarget, error)
}

// Service runs previews and applies. The HTTP handlers and the scheduler
// both go through it.
type Service struct {
	Store     Store
	Core      CoreStore
	Snapshots SnapshotStore // optional
	Sealer    vault.Sealer

	// Build makes sources; nil means the registry (Build). Tests swap in
	// fakes here.
	Build func(ctx context.Context, cfg SourceConfig, env Env) (Source, error)
	// EnumerateTimeout bounds one source enumeration. 0 = 5 minutes.
	EnumerateTimeout time.Duration
	// PreviewMaxAge is how old a preview may be and still be applied by
	// run_id. 0 = 24h. Older previews must be re-run so nobody applies a
	// week-old picture of the inventory.
	PreviewMaxAge time.Duration
	Now           func() time.Time
	Log           *slog.Logger

	// applyMu serialises applies in this process. Two concurrent applies
	// of overlapping candidates would both see "new" and create the same
	// server twice. (Across replicas the window is small and the next
	// preview shows the duplicate as a conflict; see docs.)
	applyMu sync.Mutex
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

// Env returns the secret accessors handed to source builders.
func (s *Service) Env() Env {
	return Env{
		Credential: func(ctx context.Context, id int64) (model.Credential, model.Secret, error) {
			c, err := s.Core.GetCredential(ctx, id)
			if err != nil {
				return c, model.Secret{}, fmt.Errorf("credential %d: %w", id, err)
			}
			ct, wk, err := s.Core.GetCredentialSecret(ctx, id)
			if err != nil {
				return c, model.Secret{}, err
			}
			sec, err := vault.OpenSecret(ctx, s.Sealer, ct, wk)
			return c, sec, err
		},
		Provider: func(ctx context.Context, id int64) (snapshot.ProviderConfig, []byte, error) {
			if s.Snapshots == nil {
				return snapshot.ProviderConfig{}, nil, errors.New("snapshot providers are not available in this build")
			}
			cfg, err := s.Snapshots.GetProvider(ctx, id)
			if err != nil {
				return cfg, nil, fmt.Errorf("snapshot provider %d: %w", id, err)
			}
			if !cfg.HasSecret {
				return cfg, nil, nil // ambient credentials (instance role, managed identity)
			}
			ct, wk, err := s.Snapshots.GetProviderSecret(ctx, id)
			if err != nil {
				return cfg, nil, err
			}
			sec, err := s.Sealer.Open(ctx, ct, wk)
			return cfg, sec, err
		},
	}
}

func (s *Service) build(ctx context.Context, cfg SourceConfig) (Source, error) {
	if s.Build != nil {
		return s.Build(ctx, cfg, s.Env())
	}
	return Build(ctx, cfg, s.Env())
}

// ValidateSource builds the source without contacting it, so bad settings
// fail when the admin saves rather than at the first scheduled run.
func (s *Service) ValidateSource(ctx context.Context, cfg SourceConfig) error {
	if strings.TrimSpace(cfg.Name) == "" {
		return errors.New("name is required")
	}
	if cfg.IntervalMinutes < 0 {
		return errors.New("interval_minutes must be >= 0")
	}
	if cfg.IntervalMinutes > 0 && cfg.IntervalMinutes < 5 {
		return errors.New("interval_minutes must be 0 (manual) or at least 5")
	}
	if err := validateOptions(cfg.Defaults); err != nil {
		return err
	}
	switch cfg.Kind {
	case KindAD:
		if cfg.CredentialID == nil {
			return errors.New("credential_id (the bind account) is required for Active Directory")
		}
	case KindAWS, KindAzure, KindVMware, KindNutanix, KindHyperV, KindKVM, KindTrueNAS:
		if cfg.ProviderID == nil {
			return errors.New("provider_id (a snapshot provider of the same kind) is required for cloud sources")
		}
	}
	_, err := s.build(ctx, cfg)
	return err
}

func validateOptions(o ApplyOptions) error {
	for _, t := range o.Transports {
		if !validTransports[t] {
			return fmt.Errorf("unknown transport %q (use ssh, winrm, rpc or agent)", t)
		}
	}
	return nil
}

// loadState reads everything Diff needs.
func (s *Service) loadState(ctx context.Context) (State, error) {
	var st State
	var err error
	if st.Servers, err = s.Core.ListServers(ctx, store.ServerFilter{}); err != nil {
		return st, err
	}
	if st.Links, err = s.Store.ListLinks(ctx); err != nil {
		return st, err
	}
	if st.Groups, err = s.Core.ListGroups(ctx); err != nil {
		return st, err
	}
	st.Credentials, err = s.Core.ListCredentials(ctx)
	return st, err
}

// enumerate builds and runs a saved source.
func (s *Service) enumerate(ctx context.Context, src SourceConfig) ([]Candidate, error) {
	b, err := s.build(ctx, src)
	if err != nil {
		return nil, err
	}
	timeout := s.EnumerateTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cands, err := b.Enumerate(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s source %q: %w", src.Kind, src.Name, err)
	}
	return cands, nil
}

// PreviewSource enumerates a saved source and stores the preview as a run.
// A failed enumeration is stored too (status "error"), so "last run" shows
// why a scheduled sync is not working.
func (s *Service) PreviewSource(ctx context.Context, id int64, actor, trigger string) (Run, error) {
	src, err := s.Store.GetSource(ctx, id)
	if err != nil {
		return Run{}, err
	}
	started := s.now()
	cands, err := s.enumerate(ctx, src)
	if err != nil {
		_, rerr := s.Store.CreateRun(ctx, Run{SourceID: &id, Origin: src.Kind, Mode: "preview", Trigger: trigger,
			Status: "error", Error: err.Error(), RequestedBy: actor, StartedAt: started, FinishedAt: s.now()})
		if rerr != nil {
			s.log().Error("importer: record failed run", "err", rerr)
		}
		return Run{}, err
	}
	return s.Preview(ctx, &id, src.Kind, cands, actor, trigger, started)
}

// Preview diffs candidates against the current servers and stores the run.
func (s *Service) Preview(ctx context.Context, sourceID *int64, origin string, cands []Candidate, actor, trigger string, started time.Time) (Run, error) {
	st, err := s.loadState(ctx)
	if err != nil {
		return Run{}, err
	}
	items, missing := Diff(cands, st, sourceID)
	if sourceID != nil {
		// Stamp last_seen on links the source still reports, so the UI can
		// show "last seen in AD 3 days ago" for missing machines later.
		var ids []string
		for _, c := range cands {
			if c.SourceID != "" {
				ids = append(ids, c.SourceID)
			}
		}
		if err := s.Store.TouchLinks(ctx, origin, ids); err != nil {
			s.log().Warn("importer: touch links", "err", err)
		}
	}
	if started.IsZero() {
		started = s.now()
	}
	return s.Store.CreateRun(ctx, Run{SourceID: sourceID, Origin: origin, Mode: "preview", Trigger: trigger,
		Status: "ok", Summary: Summarize(items, missing), Items: items, Missing: missing,
		RequestedBy: actor, StartedAt: started, FinishedAt: s.now()})
}

// ApplyRequest selects what to apply.
type ApplyRequest struct {
	// SourceID is the saved source (nil for CSV).
	SourceID *int64
	// RunID is the preview being applied. Required for CSV; for saved
	// sources 0 means "enumerate again now".
	RunID int64
	// Keys are the candidate keys to apply. Candidates not listed are
	// left alone.
	Keys []string
	// Options override the source's defaults when non-nil.
	Options *ApplyOptions
	Actor   string
	Trigger string // manual | schedule
}

// Apply creates or updates the selected candidates and records an apply
// run. Each candidate is re-diffed against the database as it is now, so
// applying the same selection twice is harmless: the second time every
// item is "unchanged".
func (s *Service) Apply(ctx context.Context, req ApplyRequest) (Run, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	started := s.now()
	if req.Trigger == "" {
		req.Trigger = "manual"
	}

	var src *SourceConfig
	if req.SourceID != nil {
		sc, err := s.Store.GetSource(ctx, *req.SourceID)
		if err != nil {
			return Run{}, err
		}
		src = &sc
	}
	opts := ApplyOptions{}
	if src != nil {
		opts = src.Defaults
	}
	if req.Options != nil {
		opts = *req.Options
	}
	if err := validateOptions(opts); err != nil {
		return Run{}, badInput(err)
	}

	cands, origin, err := s.applyCandidates(ctx, req, src)
	if err != nil {
		return Run{}, err
	}
	want := map[string]bool{}
	for _, k := range req.Keys {
		want[k] = true
	}

	st, err := s.loadState(ctx)
	if err != nil {
		return Run{}, err
	}
	items, missing := Diff(cands, st, req.SourceID)
	a := applier{s: s, opts: opts, st: st, origin: origin, sourceID: req.SourceID, actor: req.Actor, groups: map[string]int64{}}
	for _, g := range st.Groups {
		a.groups[strings.ToLower(g.Name)] = g.ID
	}
	for _, c := range st.Credentials {
		if a.creds == nil {
			a.creds = map[string]int64{}
		}
		a.creds[strings.ToLower(c.Name)] = c.ID
	}

	var out []Item
	found := map[string]bool{}
	for _, it := range items {
		if !want[it.Key] {
			continue
		}
		found[it.Key] = true
		a.apply(ctx, &it)
		out = append(out, it)
	}
	for _, k := range req.Keys {
		if !found[k] {
			out = append(out, Item{Candidate: Candidate{Key: k}, Applied: "skipped", Reason: "not in this import"})
		}
	}
	sum := Summarize(out, missing)
	for _, it := range out {
		switch it.Applied {
		case "created":
			sum.Created++
		case "updated":
			sum.Updated++
		case "unchanged":
			sum.Linked++
		case "skipped":
			sum.Skipped++
		case "failed":
			sum.Failed++
		}
	}
	run, err := s.Store.CreateRun(ctx, Run{SourceID: req.SourceID, Origin: origin, Mode: "apply", Trigger: req.Trigger,
		Status: "ok", Summary: sum, Items: out, Missing: missing, RequestedBy: req.Actor, StartedAt: started, FinishedAt: s.now()})
	if err != nil {
		return Run{}, err
	}
	target := fmt.Sprintf("import-run:%d", run.ID)
	if req.SourceID != nil {
		target = fmt.Sprintf("import-source:%d", *req.SourceID)
	}
	s.audit(ctx, req.Actor, "import.apply", target, map[string]any{
		"run_id": run.ID, "origin": origin, "from_preview": req.RunID, "summary": sum, "options": opts})
	return run, nil
}

// applyCandidates returns the candidates an apply works on: the stored
// preview when RunID is set, otherwise a fresh enumeration.
func (s *Service) applyCandidates(ctx context.Context, req ApplyRequest, src *SourceConfig) ([]Candidate, string, error) {
	if req.RunID == 0 {
		if src == nil {
			return nil, "", badInput(errors.New("run_id of a CSV preview is required"))
		}
		cands, err := s.enumerate(ctx, *src)
		return cands, src.Kind, err
	}
	run, err := s.Store.GetRun(ctx, req.RunID)
	if err != nil {
		return nil, "", err
	}
	if run.Mode != "preview" || run.Status != "ok" {
		return nil, "", badInput(fmt.Errorf("run %d is not a successful preview", run.ID))
	}
	if (run.SourceID == nil) != (req.SourceID == nil) || (run.SourceID != nil && *run.SourceID != *req.SourceID) {
		return nil, "", badInput(fmt.Errorf("run %d belongs to a different source", run.ID))
	}
	maxAge := s.PreviewMaxAge
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if s.now().Sub(run.FinishedAt) > maxAge {
		return nil, "", badInput(fmt.Errorf("preview %d is older than %s; preview again", run.ID, maxAge))
	}
	cands := make([]Candidate, len(run.Items))
	for i, it := range run.Items {
		cands[i] = it.Candidate
		cands[i].Errors = nil // re-validated by Diff
		if it.Status == StatusInvalid {
			cands[i].Errors = it.Errors
		}
	}
	return cands, run.Origin, nil
}

// InputError marks an error as the caller's fault (HTTP 400).
type InputError struct{ Err error }

func (e InputError) Error() string { return e.Err.Error() }
func (e InputError) Unwrap() error { return e.Err }

func badInput(err error) error { return InputError{err} }

func (s *Service) audit(ctx context.Context, actor, action, target string, details any) {
	b, _ := json.Marshal(details)
	if actor == "" {
		actor = "system"
	}
	if err := s.Core.Audit(context.WithoutCancel(ctx), model.AuditEntry{At: s.now(), Actor: actor, Action: action, Target: target, Details: b}); err != nil {
		s.log().Error("importer: audit write failed", "action", action, "err", err)
	}
}

// applier holds the per-apply caches.
type applier struct {
	s        *Service
	opts     ApplyOptions
	st       State
	origin   string
	sourceID *int64
	actor    string
	groups   map[string]int64 // lower-cased name -> id (grows as groups are created)
	creds    map[string]int64
}

// apply acts on one diffed item and sets it.Applied.
func (a *applier) apply(ctx context.Context, it *Item) {
	switch it.Status {
	case StatusConflict, StatusInvalid:
		it.Applied = "skipped"
		return
	}
	groupIDs, warn := a.groupIDs(ctx, it.Groups)
	it.Warnings = append(it.Warnings, warn...)

	var srv model.Server
	var err error
	if it.Status == StatusNew {
		srv, err = a.create(ctx, it.Candidate, groupIDs)
		if err == nil {
			it.Applied = "created"
			a.s.audit(ctx, a.actor, "server.create", fmt.Sprintf("server:%d", srv.ID),
				map[string]any{"via": "import", "origin": it.Origin, "source_id": it.SourceID, "name": srv.Name, "address": srv.Address})
		}
	} else {
		var changed bool
		srv, changed, err = a.update(ctx, *it.ServerID, it, groupIDs)
		if err == nil {
			it.Applied = "unchanged"
			if changed {
				it.Applied = "updated"
				a.s.audit(ctx, a.actor, "server.update", fmt.Sprintf("server:%d", srv.ID),
					map[string]any{"via": "import", "origin": it.Origin, "source_id": it.SourceID, "changes": it.Changes})
			}
		}
	}
	if err != nil {
		it.Applied, it.Reason = "failed", err.Error()
		return
	}
	id := srv.ID
	it.ServerID = &id

	// Remember the identity so the next run matches by source_id. A link
	// failure is not fatal: the next run still matches by address/name.
	if it.SourceID != "" {
		if err := a.s.Store.UpsertLink(ctx, Link{ServerID: srv.ID, Origin: it.Origin, ExternalID: it.SourceID, SourceID: a.sourceID, Name: it.Name, Address: it.Address}); err != nil {
			it.Warnings = append(it.Warnings, "could not record source link: "+err.Error())
		}
	}
	if a.opts.SnapshotTargets && it.Target != nil {
		if w := a.mapTarget(ctx, srv.ID, *it.Target); w != "" {
			it.Warnings = append(it.Warnings, w)
		}
	}
}

func (a *applier) create(ctx context.Context, c Candidate, groupIDs []int64) (model.Server, error) {
	srv := model.Server{
		WinRMHTTPS: true, // decisions.md #11: WinRM over HTTPS by default
		Name:       firstNonEmpty(c.Name, c.Address),
		Address:    firstNonEmpty(c.Address, c.Name),
		Port:       c.Port,
		Tags:       union(c.Tags, a.opts.Tags),
		GroupIDs:   groupIDs,
	}
	srv.Transports = a.opts.Transports
	if len(srv.Transports) == 0 {
		srv.Transports = c.Transports
	}
	if len(srv.Transports) == 0 {
		srv.Transports = DefaultTransports(c.OSFamily)
	}
	if c.Credential != "" {
		id := a.creds[strings.ToLower(c.Credential)]
		srv.CredentialID = &id
	} else if a.opts.CredentialID != nil {
		id := *a.opts.CredentialID
		srv.CredentialID = &id
	}
	return a.s.Core.CreateServer(ctx, srv)
}

// update applies the item's planned changes plus the apply options'
// tags/group. It reads the server again so it never writes back stale
// fields from the preview.
func (a *applier) update(ctx context.Context, id int64, it *Item, groupIDs []int64) (model.Server, bool, error) {
	srv, err := a.s.Core.GetServer(ctx, id)
	if err != nil {
		return srv, false, err
	}
	before := fmt.Sprintf("%s|%s|%d|%v|%v", srv.Name, srv.Address, srv.Port, srv.Tags, srv.GroupIDs)
	for _, ch := range it.Changes {
		switch ch.Field {
		case "name":
			srv.Name = ch.To
		case "address":
			srv.Address = ch.To
		case "port":
			srv.Port = it.Port
		}
	}
	srv.Tags = union(srv.Tags, union(it.Tags, a.opts.Tags))
	for _, g := range groupIDs {
		if !slices.Contains(srv.GroupIDs, g) {
			srv.GroupIDs = append(srv.GroupIDs, g)
		}
	}
	if fmt.Sprintf("%s|%s|%d|%v|%v", srv.Name, srv.Address, srv.Port, srv.Tags, srv.GroupIDs) == before {
		return srv, false, nil
	}
	if srv.GroupIDs == nil {
		srv.GroupIDs = []int64{} // non-nil: UpdateServer only touches groups when non-nil
	}
	out, err := a.s.Core.UpdateServer(ctx, srv)
	return out, true, err
}

// groupIDs resolves the candidate's suggested groups plus the option's
// group, creating missing ones only when CreateGroups is set.
func (a *applier) groupIDs(ctx context.Context, names []string) ([]int64, []string) {
	var ids []int64
	var warn []string
	if a.opts.GroupID != nil {
		ids = append(ids, *a.opts.GroupID)
	}
	for _, n := range names {
		key := strings.ToLower(n)
		id, ok := a.groups[key]
		if !ok && a.opts.CreateGroups {
			g, err := a.s.Core.CreateGroup(ctx, model.Group{Name: n, Description: "Created by import (" + a.origin + ")"})
			if err != nil {
				warn = append(warn, fmt.Sprintf("could not create group %q: %v", n, err))
				continue
			}
			a.s.audit(ctx, a.actor, "group.create", fmt.Sprintf("group:%d", g.ID), map[string]any{"via": "import", "name": n})
			id, ok = g.ID, true
			a.groups[key] = id
		}
		if !ok {
			warn = append(warn, fmt.Sprintf("group %q skipped: it does not exist", n))
			continue
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, warn
}

// mapTarget creates a snapshot target for the server unless one exists:
// an admin-set target is never overwritten by an import.
func (a *applier) mapTarget(ctx context.Context, serverID int64, t SnapshotTarget) string {
	if a.s.Snapshots == nil {
		return "snapshot targets unavailable"
	}
	if _, err := a.s.Snapshots.GetTarget(ctx, serverID); err == nil {
		return ""
	} else if !errors.Is(err, store.ErrNotFound) {
		return "snapshot target: " + err.Error()
	}
	_, err := a.s.Snapshots.PutTarget(ctx, snapshot.ServerTarget{ServerID: serverID, ProviderID: t.ProviderID,
		VMID: t.VMID, VMName: t.VMName, InstanceUUID: t.InstanceUUID, Region: t.Region, ResourceGroup: t.ResourceGroup})
	if err != nil {
		return "snapshot target: " + err.Error()
	}
	a.s.audit(ctx, a.actor, "snapshot_target.put", fmt.Sprintf("server:%d", serverID), map[string]any{"via": "import", "target": t})
	return ""
}

// DefaultTransports picks transports from an OS hint: WinRM for Windows
// (on by default on every Windows Server), SSH for everything else.
func DefaultTransports(osFamily string) []string {
	if osFamily == "windows" {
		return []string{"winrm"}
	}
	return []string{"ssh"}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// union appends b's entries missing from a (case-insensitive), keeping
// order and never returning nil.
func union(a, b []string) []string {
	out := append([]string{}, a...)
	for _, v := range b {
		if v != "" && !containsFold(out, v) {
			out = append(out, v)
		}
	}
	return out
}
