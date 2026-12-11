package ossnap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// stubStore implements the two snapshot.Store methods the API and
// Service.TargetFor use; the embedded nil interface panics on anything else.
type stubStore struct {
	snapshot.Store
	providers []snapshot.ProviderConfig
	targets   map[int64]snapshot.ServerTarget
}

func (s *stubStore) ListProviders(context.Context) ([]snapshot.ProviderConfig, error) {
	return s.providers, nil
}

func (s *stubStore) GetTarget(_ context.Context, id int64) (snapshot.ServerTarget, error) {
	if t, ok := s.targets[id]; ok {
		return t, nil
	}
	return snapshot.ServerTarget{}, store.ErrNotFound
}

// No snapshot policies in these tests: every server uses mode "auto".
func (s *stubStore) GetServerPolicy(context.Context, int64) (snapshot.ServerPolicy, error) {
	return snapshot.ServerPolicy{}, store.ErrNotFound
}

func (s *stubStore) ListGroupPolicies(context.Context, []int64) ([]snapshot.GroupPolicy, error) {
	return nil, nil
}

type stubServers map[int64]model.Server

func (s stubServers) GetServer(_ context.Context, id int64) (model.Server, error) {
	if srv, ok := s[id]; ok {
		return srv, nil
	}
	return model.Server{}, store.ErrNotFound
}

func TestCapabilitiesAPI(t *testing.T) {
	srv := linuxSrv()
	srv.GroupIDs = []int64{3}
	host := linuxHost(detectLVM)
	st := &stubStore{providers: []snapshot.ProviderConfig{{ID: 9, Kind: Kind, Name: "os"}}}
	api := &API{Snapshots: &snapshot.Service{Store: st, Servers: stubServers{7: srv}}, Conn: &fakeConn{srv: srv, before: host}}
	mux := http.NewServeMux()
	api.Routes(mux)

	call := func(p auth.Principal, id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/v1/servers/"+id+"/os-snapshot/capabilities", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	groupOp := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{3: model.RoleOperator}}
	rec := call(groupOp, "7")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var got CapabilitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.ProviderConfigured || got.HasTarget || got.Best == nil || got.Best.Method != MethodLVM || !got.Best.FullRollback || len(got.Methods) != 2 {
		t.Fatalf("%+v", got)
	}
	// Viewer on the group, or operator on another group: forbidden.
	if rec := call(auth.Principal{GroupRoles: map[int64]model.Role{3: model.RoleViewer}}, "7"); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if rec := call(auth.Principal{GroupRoles: map[int64]model.Role{4: model.RoleOperator}}, "7"); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if rec := call(auth.Principal{Roles: []model.Role{model.RoleAdmin}}, "8"); rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

// Without a hypervisor target, Service.TargetFor falls back to the "os"
// provider; with none configured it still reports ErrNoTarget.
func TestServiceFallsBackToOSProvider(t *testing.T) {
	st := &stubStore{targets: map[int64]snapshot.ServerTarget{}}
	svc := &snapshot.Service{Store: st, Servers: stubServers{7: linuxSrv()}}
	if _, _, err := svc.TargetFor(context.Background(), 7); !errors.Is(err, snapshot.ErrNoTarget) {
		t.Fatalf("got %v", err)
	}
	st.providers = []snapshot.ProviderConfig{{ID: 1, Kind: snapshot.KindVMware}, {ID: 9, Kind: Kind}}
	tg, stt, err := svc.TargetFor(context.Background(), 7)
	if err != nil || stt.ProviderID != 9 || tg.ServerID != 7 || tg.Hostname != "db1" {
		t.Fatalf("%+v %+v %v", tg, stt, err)
	}
	// A configured hypervisor target always wins.
	st.targets[7] = snapshot.ServerTarget{ServerID: 7, ProviderID: 1, VMID: "vm-1"}
	if _, stt, _ := svc.TargetFor(context.Background(), 7); stt.ProviderID != 1 {
		t.Fatalf("%+v", stt)
	}
}

// A host without full rollback is told how to get it; a host with a target
// is told that the target, not the os provider, is what deployments use.
func TestCapabilitiesAPITargetAdvice(t *testing.T) {
	srv := linuxSrv()
	srv.GroupIDs = []int64{3}
	host := linuxHost(fixture(t, "al2023-xfs-nvme.txt")).On("dnf history list", fake.Response{Stdout: dnfHistory4})
	st := &stubStore{targets: map[int64]snapshot.ServerTarget{}}
	api := &API{Snapshots: &snapshot.Service{Store: st, Servers: stubServers{7: srv}}, Conn: &fakeConn{srv: srv, before: host}}
	mux := http.NewServeMux()
	api.Routes(mux)
	get := func() CapabilitiesResponse {
		req := httptest.NewRequest("GET", "/api/v1/servers/7/os-snapshot/capabilities", nil)
		req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Roles: []model.Role{model.RoleAdmin}}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var got CapabilitiesResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return got
	}
	got := get()
	notes := strings.Join(got.Notes, "\n")
	if got.ProviderConfigured || got.Best.FullRollback || !strings.Contains(notes, "add an aws snapshot target") || !strings.Contains(notes, "Add a hypervisor/cloud snapshot target") {
		t.Fatalf("%+v", got)
	}
	st.targets[7] = snapshot.ServerTarget{ServerID: 7, ProviderID: 1, VMID: "i-0abc"}
	if got := get(); !got.HasTarget || !strings.Contains(strings.Join(got.Notes, "\n"), "deployments snapshot through it") {
		t.Fatalf("%+v", got)
	}
}

func TestForceMethod(t *testing.T) {
	caps := Capabilities{Methods: []MethodInfo{{Method: MethodLVM, FullRollback: true}, {Method: MethodDNFHistory}}}
	caps.Best = &caps.Methods[0]
	if err := forceMethod(&caps, ""); err != nil || caps.Best.Method != MethodLVM {
		t.Fatalf("empty keeps best: %v %+v", err, caps.Best)
	}
	if err := forceMethod(&caps, "dnf_history"); err != nil || caps.Best.Method != MethodDNFHistory {
		t.Fatalf("force: %v %+v", err, caps.Best)
	}
	err := forceMethod(&caps, "zfs")
	if !errors.Is(err, snapshot.ErrUnsupported) {
		t.Fatalf("a method the host lacks must fail, not fall back: %v", err)
	}
}
