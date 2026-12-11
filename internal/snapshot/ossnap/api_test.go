package ossnap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/store"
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
