package snapshot

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func (m *memStore) GetServerPolicy(_ context.Context, id int64) (ServerPolicy, error) {
	p, ok := m.spol[id]
	if !ok {
		return p, store.ErrNotFound
	}
	return p, nil
}
func (m *memStore) PutServerPolicy(_ context.Context, p ServerPolicy) (ServerPolicy, error) {
	m.spol[p.ServerID] = p
	return p, nil
}
func (m *memStore) DeleteServerPolicy(_ context.Context, id int64) error {
	delete(m.spol, id)
	return nil
}
func (m *memStore) GetGroupPolicy(_ context.Context, id int64) (GroupPolicy, error) {
	p, ok := m.gpol[id]
	if !ok {
		return p, store.ErrNotFound
	}
	return p, nil
}
func (m *memStore) PutGroupPolicy(_ context.Context, p GroupPolicy) (GroupPolicy, error) {
	m.gpol[p.GroupID] = p
	return p, nil
}
func (m *memStore) DeleteGroupPolicy(_ context.Context, id int64) error {
	delete(m.gpol, id)
	return nil
}
func (m *memStore) ListGroupPolicies(_ context.Context, ids []int64) ([]GroupPolicy, error) {
	var out []GroupPolicy
	for _, id := range ids {
		if p, ok := m.gpol[id]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func TestEffectivePolicyPrecedence(t *testing.T) {
	e := newEnv(t) // server 1 is in group 7, server 2 in none
	ctx := context.Background()
	eff := func(id int64) Effective {
		t.Helper()
		x, err := e.svc.EffectivePolicy(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	if x := eff(1); x.Mode != ModeAuto || x.Source != SourceDefault {
		t.Fatalf("default: %+v", x)
	}
	e.st.PutGroupPolicy(ctx, GroupPolicy{GroupID: 7, Policy: Policy{Mode: ModeNone}})
	if x := eff(1); x.Mode != ModeNone || x.Source != SourceGroup || x.GroupID != 7 {
		t.Fatalf("group: %+v", x)
	}
	if x := eff(2); x.Source != SourceDefault {
		t.Fatalf("server outside the group: %+v", x)
	}
	e.st.PutServerPolicy(ctx, ServerPolicy{ServerID: 1, Policy: Policy{Mode: ModeOS, Method: "lvm"}})
	if x := eff(1); x.Mode != ModeOS || x.Method != "lvm" || x.Source != SourceServer {
		t.Fatalf("server override: %+v", x)
	}
}

func TestEffectivePolicyProtectedGroupBeatsNone(t *testing.T) {
	e := newEnv(t)
	e.svc.Servers = fakeServers{1: {ID: 1, Name: "web1", Address: "10.0.0.1", GroupIDs: []int64{3, 5, 9}}}
	ctx := context.Background()
	e.st.PutGroupPolicy(ctx, GroupPolicy{GroupID: 3, Policy: Policy{Mode: ModeNone}})
	e.st.PutGroupPolicy(ctx, GroupPolicy{GroupID: 9, Policy: Policy{Mode: ModeOS}})
	e.st.PutGroupPolicy(ctx, GroupPolicy{GroupID: 5, Policy: Policy{Mode: ModeAuto}})
	x, _ := e.svc.EffectivePolicy(ctx, 1)
	if x.GroupID != 5 {
		t.Fatalf("want the lowest group that snapshots (5), got %+v", x)
	}
}

func TestTargetForModes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	hv, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "lab", Kind: "fake"}, nil, nil)
	osp, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "os", Kind: KindOS}, nil, nil)
	e.st.PutTarget(ctx, ServerTarget{ServerID: 1, ProviderID: hv.ID, VMName: "web1-vm"})

	set := func(p Policy) { e.st.PutServerPolicy(ctx, ServerPolicy{ServerID: 1, Policy: p}) }

	set(Policy{Mode: ModeNone})
	if _, _, err := e.svc.TargetFor(ctx, 1); !errors.Is(err, ErrDisabled) {
		t.Fatalf("none: %v", err)
	}
	if _, err := e.svc.TakeSnapshot(ctx, 1, "x"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("take with none: %v", err)
	}
	if recs, _ := e.st.ListSnapshots(ctx, 1); len(recs) != 0 {
		t.Fatalf("a disabled server must leave no record: %+v", recs)
	}

	set(Policy{Mode: ModeOS, Method: "lvm"})
	tg, st, err := e.svc.TargetFor(ctx, 1)
	if err != nil || st.ProviderID != osp.ID || tg.Method != "lvm" || tg.VMName != "" {
		t.Fatalf("os: %+v %+v %v", tg, st, err)
	}

	set(Policy{Mode: ModeHypervisor})
	tg, st, err = e.svc.TargetFor(ctx, 1)
	if err != nil || st.ProviderID != hv.ID || tg.VMName != "web1-vm" {
		t.Fatalf("hypervisor with own target: %+v %+v %v", tg, st, err)
	}
	// Hypervisor policy never falls back to the OS level.
	if _, _, err := e.svc.TargetFor(ctx, 2); err != nil && !errors.Is(err, ErrNoTarget) {
		t.Fatal(err)
	}
	e.st.PutServerPolicy(ctx, ServerPolicy{ServerID: 2, Policy: Policy{Mode: ModeHypervisor}})
	if _, _, err := e.svc.TargetFor(ctx, 2); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("hypervisor without target or provider must be ErrNoTarget (not OS): %v", err)
	}
	// A provider named by the policy is used without a target row.
	e.st.PutServerPolicy(ctx, ServerPolicy{ServerID: 2, Policy: Policy{Mode: ModeHypervisor, ProviderID: hv.ID}})
	tg, st, err = e.svc.TargetFor(ctx, 2)
	if err != nil || st.ProviderID != hv.ID || tg.VMName != "" || tg.Address != "10.0.0.2" {
		t.Fatalf("policy provider, auto match: %+v %+v %v", tg, st, err)
	}

	set(Policy{Mode: ModeAuto})
	if _, st, err := e.svc.TargetFor(ctx, 1); err != nil || st.ProviderID != hv.ID {
		t.Fatalf("auto prefers the target: %+v %v", st, err)
	}
}

func TestPolicyHTTP(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := auth.Principal{Roles: []model.Role{model.RoleAdmin}}
	hv, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "lab", Kind: "fake"}, nil, nil)
	osp, _ := e.st.CreateProvider(ctx, ProviderConfig{Name: "os", Kind: KindOS}, nil, nil)

	bad := []Policy{
		{Mode: "bogus"},
		{Mode: ModeNone, Method: "lvm"},
		{Mode: ModeOS, Method: "nope"},
		{Mode: ModeOS, ProviderID: hv.ID},
		{Mode: ModeHypervisor, ProviderID: 999},
		{Mode: ModeHypervisor, ProviderID: osp.ID},
		{Mode: ModeHypervisor, Method: "lvm"},
	}
	for _, p := range bad {
		if code, _ := e.do(t, admin, "PUT", "/api/v1/servers/1/snapshot-policy", p); code != http.StatusBadRequest {
			t.Errorf("%+v: want 400, got %d", p, code)
		}
	}
	if code, _ := e.do(t, admin, "PUT", "/api/v1/servers/1/snapshot-policy", Policy{Mode: ModeHypervisor, ProviderID: hv.ID}); code != http.StatusOK {
		t.Fatalf("valid put: %d", code)
	}
	code, out := e.do(t, admin, "GET", "/api/v1/servers/1/snapshot-policy", nil)
	eff, _ := out["effective"].(map[string]any)
	if code != 200 || out["override"] == nil || eff["source"] != "server" || eff["mode"] != "hypervisor" {
		t.Fatalf("get: %d %+v", code, out)
	}
	if code, _ := e.do(t, admin, "DELETE", "/api/v1/servers/1/snapshot-policy", nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if code, _ = e.do(t, admin, "PUT", "/api/v1/groups/7/snapshot-policy", Policy{Mode: ModeNone}); code != 200 {
		t.Fatalf("group put: %d", code)
	}
	_, out = e.do(t, admin, "GET", "/api/v1/servers/1/snapshot-policy", nil)
	eff, _ = out["effective"].(map[string]any)
	if out["override"] != nil || eff["source"] != "group" || eff["mode"] != "none" {
		t.Fatalf("inherit: %+v", out)
	}
	if code, _ := e.do(t, admin, "POST", "/api/v1/servers/1/snapshots", map[string]string{"label": "x"}); code != http.StatusConflict {
		t.Fatalf("manual snapshot with none: want 409, got %d", code)
	}
	op := auth.Principal{Roles: []model.Role{model.RoleOperator}}
	if code, _ := e.do(t, op, "PUT", "/api/v1/servers/1/snapshot-policy", Policy{Mode: ModeNone}); code == 200 {
		t.Fatal("operators must not set policy")
	}
}
