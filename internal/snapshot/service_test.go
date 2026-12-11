package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// ---- fakes ----

type memStore struct {
	mu      sync.Mutex
	provs   map[int64]ProviderConfig
	secrets map[int64][2][]byte
	targets map[int64]ServerTarget
	snaps   map[int64]Record
	spol    map[int64]ServerPolicy
	gpol    map[int64]GroupPolicy
	next    int64
	now     func() time.Time
}

func newMemStore(now func() time.Time) *memStore {
	return &memStore{provs: map[int64]ProviderConfig{}, secrets: map[int64][2][]byte{}, targets: map[int64]ServerTarget{}, spol: map[int64]ServerPolicy{}, gpol: map[int64]GroupPolicy{}, snaps: map[int64]Record{}, now: now}
}

func (m *memStore) ListProviders(context.Context) ([]ProviderConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ProviderConfig
	for _, p := range m.provs {
		out = append(out, p)
	}
	return out, nil
}
func (m *memStore) GetProvider(_ context.Context, id int64) (ProviderConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.provs[id]
	if !ok {
		return p, store.ErrNotFound
	}
	return p, nil
}
func (m *memStore) GetProviderSecret(_ context.Context, id int64) ([]byte, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.secrets[id]
	return s[0], s[1], nil
}
func (m *memStore) CreateProvider(_ context.Context, p ProviderConfig, ct, wk []byte) (ProviderConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	p.ID, p.HasSecret = m.next, len(ct) > 0
	m.provs[p.ID] = p
	m.secrets[p.ID] = [2][]byte{ct, wk}
	return p, nil
}
func (m *memStore) UpdateProvider(_ context.Context, p ProviderConfig) (ProviderConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.provs[p.ID]
	if !ok {
		return p, store.ErrNotFound
	}
	p.HasSecret, p.Kind = old.HasSecret, old.Kind
	m.provs[p.ID] = p
	return p, nil
}
func (m *memStore) UpdateProviderSecret(_ context.Context, id int64, ct, wk []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.provs[id]
	p.HasSecret = len(ct) > 0
	m.provs[id] = p
	m.secrets[id] = [2][]byte{ct, wk}
	return nil
}
func (m *memStore) DeleteProvider(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.targets {
		if t.ProviderID == id {
			return store.ErrConflict
		}
	}
	delete(m.provs, id)
	return nil
}
func (m *memStore) GetTarget(_ context.Context, sid int64) (ServerTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[sid]
	if !ok {
		return t, store.ErrNotFound
	}
	return t, nil
}
func (m *memStore) PutTarget(_ context.Context, t ServerTarget) (ServerTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets[t.ServerID] = t
	return t, nil
}
func (m *memStore) DeleteTarget(_ context.Context, sid int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.targets, sid)
	return nil
}
func (m *memStore) CreateSnapshot(_ context.Context, r Record) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	r.ID, r.CreatedAt = m.next, m.now()
	m.snaps[r.ID] = r
	return r, nil
}
func (m *memStore) GetSnapshot(_ context.Context, id int64) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.snaps[id]
	if !ok {
		return r, store.ErrNotFound
	}
	return r, nil
}
func (m *memStore) ListSnapshots(_ context.Context, sid int64) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Record{}
	for _, r := range m.snaps {
		if r.ServerID == sid {
			out = append(out, r)
		}
	}
	return out, nil
}
func (m *memStore) UpdateSnapshot(_ context.Context, r Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.snaps[r.ID]
	r.CreatedAt = old.CreatedAt
	m.snaps[r.ID] = r
	return nil
}
func (m *memStore) SetSnapshotStatus(_ context.Context, id int64, from []Status, to Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.snaps[id]
	if !ok {
		return store.ErrNotFound
	}
	if !slices.Contains(from, r.Status) {
		return store.ErrConflict
	}
	r.Status = to
	m.snaps[id] = r
	return nil
}
func (m *memStore) ListExpiredSnapshots(_ context.Context, now time.Time) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for _, r := range m.snaps {
		h := m.provs[r.ProviderID].RetentionHours
		if h > 0 && r.Ref != nil && slices.Contains([]Status{StatusReady, StatusReverted, StatusFailed}, r.Status) &&
			r.CreatedAt.Before(now.Add(-time.Duration(h)*time.Hour)) {
			out = append(out, r)
		}
	}
	return out, nil
}

type fakeServers map[int64]model.Server

func (f fakeServers) GetServer(_ context.Context, id int64) (model.Server, error) {
	s, ok := f[id]
	if !ok {
		return s, store.ErrNotFound
	}
	return s, nil
}

// xorSealer is a toy sealer: enough to prove secrets are not stored raw.
type xorSealer struct{}

func (xorSealer) Seal(_ context.Context, p []byte) ([]byte, []byte, error) {
	out := bytes.Clone(p)
	for i := range out {
		out[i] ^= 0x5a
	}
	return out, []byte("k"), nil
}
func (x xorSealer) Open(ctx context.Context, c, _ []byte) ([]byte, error) {
	out, _, err := x.Seal(ctx, c)
	return out, err
}

type fakeProvider struct {
	mu        sync.Mutex
	secret    string
	snaps     map[string]bool
	reverted  []string
	revertErr error
}

func (f *fakeProvider) Kind() string { return "fake" }
func (f *fakeProvider) Locate(_ context.Context, t Target) (VMRef, error) {
	if t.Address == "" {
		return VMRef{}, ErrVMNotFound
	}
	return VMRef{Kind: "fake", ID: "vm-" + t.Address}, nil
}
func (f *fakeProvider) Snapshot(_ context.Context, vm VMRef, name string, _ Options) (SnapshotRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snaps[name] = true
	return SnapshotRef{Kind: "fake", VM: vm, ID: name, Name: name}, nil
}
func (f *fakeProvider) Revert(_ context.Context, s SnapshotRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revertErr != nil {
		return f.revertErr
	}
	f.reverted = append(f.reverted, s.ID)
	return nil
}
func (f *fakeProvider) Delete(_ context.Context, s SnapshotRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.snaps, s.ID)
	return nil
}
func (f *fakeProvider) Test(context.Context) error {
	if f.secret != `{"password":"good"}` {
		return errors.New("bad credentials")
	}
	return nil
}

type env struct {
	svc  *Service
	st   *memStore
	prov *fakeProvider
	now  time.Time
	mux  *http.ServeMux
}

func newEnv(t *testing.T) *env {
	e := &env{now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), prov: &fakeProvider{snaps: map[string]bool{}}}
	clock := func() time.Time { return e.now }
	e.st = newMemStore(clock)
	e.svc = &Service{
		Store:   e.st,
		Servers: fakeServers{1: {ID: 1, Name: "web1", Address: "10.0.0.1", GroupIDs: []int64{7}}, 2: {ID: 2, Name: "db1", Address: "10.0.0.2"}},
		Sealer:  xorSealer{},
		Now:     clock,
		NewProvider: func(cfg ProviderConfig, secret []byte) (Provider, error) {
			if cfg.Kind != "fake" {
				return nil, ErrUnknownKind
			}
			e.prov.secret = string(secret)
			return e.prov, nil
		},
	}
	e.mux = http.NewServeMux()
	e.svc.Routes(e.mux)
	t.Cleanup(e.svc.Wait)
	return e
}

func (e *env) do(t *testing.T, p auth.Principal, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	rw := httptest.NewRecorder()
	e.mux.ServeHTTP(rw, req)
	e.svc.Wait() // let background work finish so assertions are deterministic
	var out map[string]any
	_ = json.Unmarshal(rw.Body.Bytes(), &out)
	return rw.Code, out
}

var (
	admin    = auth.Principal{Username: "alice", Roles: []model.Role{model.RoleAdmin}}
	groupOp  = auth.Principal{Username: "bob", GroupRoles: map[int64]model.Role{7: model.RoleOperator}}
	viewerOn = auth.Principal{Username: "carol", Roles: []model.Role{model.RoleViewer}}
)

// ---- tests ----

func TestSnapshotName(t *testing.T) {
	got := SnapshotName("web 1.example.com", "pre-patch job#42", 9, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if got != "pw-9-web-1.example.com-pre-patch-job-42-20260102T030405Z" {
		t.Fatal(got)
	}
	long := SnapshotName(strings.Repeat("h", 200), strings.Repeat("l", 200), 123456, time.Now())
	if len(long) > 80 {
		t.Fatalf("name too long: %d", len(long))
	}
}

func TestHTTPFlow(t *testing.T) {
	e := newEnv(t)

	// Create provider; secret is sealed and never echoed.
	code, body := e.do(t, admin, "POST", "/api/v1/snapshot-providers", map[string]any{
		"name": "lab", "kind": "fake", "retention_hours": 24, "secret": map[string]string{"password": "good"},
	})
	if code != 201 || body["has_secret"] != true || body["secret"] != nil {
		t.Fatalf("create: %d %v", code, body)
	}
	if ct := e.st.secrets[1][0]; bytes.Contains(ct, []byte("good")) {
		t.Fatal("secret stored in clear")
	}
	if code, _ := e.do(t, admin, "POST", "/api/v1/snapshot-providers", map[string]any{"name": "x", "kind": "nope"}); code != 400 {
		t.Fatalf("unknown kind: %d", code)
	}
	if code, _ := e.do(t, groupOp, "GET", "/api/v1/snapshot-providers", nil); code != 403 {
		t.Fatalf("non-admin list: %d", code)
	}

	code, body = e.do(t, admin, "POST", "/api/v1/snapshot-providers/1/test", nil)
	if code != 200 || body["ok"] != true {
		t.Fatalf("test: %d %v", code, body)
	}

	// No target yet -> 409.
	if code, _ := e.do(t, admin, "POST", "/api/v1/servers/1/snapshots", map[string]string{"label": "x"}); code != 409 {
		t.Fatalf("no target: %d", code)
	}
	code, body = e.do(t, admin, "PUT", "/api/v1/servers/1/snapshot-target", map[string]any{"provider_id": 1, "vm_name": "web1-vm"})
	if code != 200 || body["server_id"] != float64(1) {
		t.Fatalf("put target: %d %v", code, body)
	}
	code, body = e.do(t, admin, "POST", "/api/v1/servers/1/snapshot-target/locate", nil)
	if code != 200 || body["id"] != "vm-10.0.0.1" {
		t.Fatalf("locate: %d %v", code, body)
	}

	// Group-scoped operator can snapshot server 1 (in group 7) but not 2.
	code, body = e.do(t, groupOp, "POST", "/api/v1/servers/1/snapshots", map[string]string{"label": "pre-patch"})
	if code != 202 || body["status"] != "creating" {
		t.Fatalf("take: %d %v", code, body)
	}
	if code, _ := e.do(t, groupOp, "POST", "/api/v1/servers/2/snapshots", nil); code != 403 {
		t.Fatalf("other server: %d", code)
	}
	snapID := int64(body["id"].(float64))
	rec, _ := e.st.GetSnapshot(context.Background(), snapID)
	if rec.Status != StatusReady || rec.Ref == nil || rec.RequestedBy != "bob" {
		t.Fatalf("record: %+v", rec)
	}

	code, body = e.do(t, viewerOn, "GET", "/api/v1/servers/1/snapshots", nil)
	if code != 200 || len(body["items"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, body)
	}

	// Viewer cannot revert; operator can.
	if code, _ := e.do(t, viewerOn, "POST", "/api/v1/snapshots/2/revert", nil); code != 403 {
		t.Fatalf("viewer revert: %d", code)
	}
	if code, _ := e.do(t, groupOp, "POST", "/api/v1/snapshots/2/revert", nil); code != 202 {
		t.Fatalf("revert: %d", code)
	}
	rec, _ = e.st.GetSnapshot(context.Background(), snapID)
	if rec.Status != StatusReverted || rec.RevertedAt == nil || len(e.prov.reverted) != 1 {
		t.Fatalf("after revert: %+v", rec)
	}

	// Provider in use -> 409; delete snapshot then target then provider.
	if code, _ := e.do(t, admin, "DELETE", "/api/v1/snapshot-providers/1", nil); code != 409 {
		t.Fatalf("delete in-use provider: %d", code)
	}
	if code, _ := e.do(t, admin, "DELETE", "/api/v1/snapshots/2", nil); code != 202 {
		t.Fatalf("delete snapshot: %d", code)
	}
	rec, _ = e.st.GetSnapshot(context.Background(), snapID)
	if rec.Status != StatusDeleted || len(e.prov.snaps) != 0 {
		t.Fatalf("after delete: %+v", rec)
	}
	// Deleting again is a conflict (already deleted).
	if code, _ := e.do(t, admin, "DELETE", "/api/v1/snapshots/2", nil); code != 409 {
		t.Fatalf("double delete: %d", code)
	}
}

func TestPatchProviderKeepsSecret(t *testing.T) {
	e := newEnv(t)
	e.do(t, admin, "POST", "/api/v1/snapshot-providers", map[string]any{"name": "lab", "kind": "fake", "secret": map[string]string{"password": "good"}})
	code, body := e.do(t, admin, "PATCH", "/api/v1/snapshot-providers/1", map[string]any{"name": "lab2"})
	if code != 200 || body["name"] != "lab2" || body["has_secret"] != true {
		t.Fatalf("patch: %d %v", code, body)
	}
	if e.prov.secret != `{"password":"good"}` {
		t.Fatalf("validation did not use stored secret: %q", e.prov.secret)
	}
	if code, _ := e.do(t, admin, "PATCH", "/api/v1/snapshot-providers/1", map[string]any{"kind": "vmware"}); code != 400 {
		t.Fatalf("kind change: %d", code)
	}
	e.do(t, admin, "PATCH", "/api/v1/snapshot-providers/1", map[string]any{"secret": map[string]string{"password": "bad"}})
	_, body = e.do(t, admin, "POST", "/api/v1/snapshot-providers/1/test", nil)
	if body["ok"] != false {
		t.Fatalf("test with bad secret: %v", body)
	}
}

func TestServiceRevertFailureKeepsReady(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "lab", Kind: "fake"}, nil, nil)
	e.st.PutTarget(ctx, ServerTarget{ServerID: 1, ProviderID: p.ID})
	rec, err := e.svc.TakeSnapshot(ctx, 1, "pre-patch")
	if err != nil || rec.Status != StatusReady || rec.RequestedBy != "system" {
		t.Fatalf("take: %v %+v", err, rec)
	}
	e.prov.revertErr = errors.New("boom")
	if err := e.svc.RevertSnapshot(ctx, rec.ID); err == nil {
		t.Fatal("want error")
	}
	got, _ := e.st.GetSnapshot(ctx, rec.ID)
	if got.Status != StatusReady || !strings.Contains(got.Error, "boom") {
		t.Fatalf("after failed revert: %+v", got)
	}
	if _, err := e.svc.TakeSnapshot(ctx, 2, "x"); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("no target: %v", err)
	}
}

func TestPrune(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	keep, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "forever", Kind: "fake"}, nil, nil)
	short, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "short", Kind: "fake", RetentionHours: 2}, nil, nil)
	e.st.PutTarget(ctx, ServerTarget{ServerID: 1, ProviderID: short.ID})
	e.st.PutTarget(ctx, ServerTarget{ServerID: 2, ProviderID: keep.ID})
	old1, _ := e.svc.TakeSnapshot(ctx, 1, "old")
	old2, _ := e.svc.TakeSnapshot(ctx, 2, "old")
	e.now = e.now.Add(3 * time.Hour)
	fresh, _ := e.svc.TakeSnapshot(ctx, 1, "fresh")

	n, err := e.svc.Prune(ctx)
	if err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	for id, want := range map[int64]Status{old1.ID: StatusDeleted, old2.ID: StatusReady, fresh.ID: StatusReady} {
		if r, _ := e.st.GetSnapshot(ctx, id); r.Status != want {
			t.Errorf("snapshot %d: %s, want %s", id, r.Status, want)
		}
	}
}

func TestDecodeSettingsRejectsUnknown(t *testing.T) {
	var v struct {
		Region string `json:"region"`
	}
	if err := DecodeSettings(json.RawMessage(`{"regoin":"x"}`), &v); err == nil {
		t.Fatal("want error")
	}
	if err := DecodeSettings(nil, &v); err != nil {
		t.Fatal(err)
	}
}

func TestPollHonoursContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := Poll(ctx, time.Millisecond, func(context.Context) (bool, error) { return false, nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestClearSecret(t *testing.T) {
	e := newEnv(t)
	e.do(t, admin, "POST", "/api/v1/snapshot-providers", map[string]any{"name": "lab", "kind": "fake", "secret": map[string]string{"password": "good"}})
	code, body := e.do(t, admin, "PATCH", "/api/v1/snapshot-providers/1", map[string]any{"secret": map[string]string{}})
	if code != 200 || body["has_secret"] != false {
		t.Fatalf("clear: %d %v", code, body)
	}
}
