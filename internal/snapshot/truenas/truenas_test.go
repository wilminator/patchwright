package truenas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/wilminator/patchwright/internal/snapshot"
)

// fakeNAS is a tiny in-memory TrueNAS middleware: enough of vm.* and
// pool.snapshot.* for the provider, over a real TLS WebSocket.
type fakeNAS struct {
	t     *testing.T
	mu    sync.Mutex
	calls []string
	vms   []map[string]any
	state map[int64]string
	snaps map[string]uint64 // id -> createtxg
	txg   uint64
	jobs  int64
	key   string
	fail  map[string]string // method -> error reason
}

func newFakeNAS(t *testing.T) (*fakeNAS, *httptest.Server) {
	f := &fakeNAS{t: t, key: "1-secretkey", state: map[int64]string{1: "RUNNING", 2: "STOPPED", 3: "RUNNING"},
		snaps: map[string]uint64{"tank/vms/web1-a1b2@auto-2026-12-01": 10}, txg: 100, fail: map[string]string{}}
	// 25.10+ layout: dtype inside attributes. VM 2 uses the older layout
	// with dtype next to attributes; VM 3 has a RAW file disk.
	if err := json.Unmarshal([]byte(`[
	 {"id":1,"name":"web1","uuid":"0F6C2F1E-AAAA-4BBB-8CCC-DDDDEEEEFFFF","description":"Debian 13","devices":[
	   {"id":1,"vm":1,"attributes":{"dtype":"DISK","path":"/dev/zvol/tank/vms/web1-a1b2","type":"VIRTIO"}},
	   {"id":2,"vm":1,"attributes":{"dtype":"DISK","path":"/dev/zvol/tank/vms/web1-data"}},
	   {"id":3,"vm":1,"attributes":{"dtype":"NIC","mac":"00:A0:98:12:34:56","nic_attach":"br0"}},
	   {"id":4,"vm":1,"attributes":{"dtype":"CDROM","path":"/mnt/tank/iso/debian.iso"}}]},
	 {"id":2,"name":"win11","uuid":"11111111-2222-3333-4444-555555555555","description":"Windows 11","devices":[
	   {"id":5,"vm":2,"dtype":"DISK","attributes":{"path":"/dev/zvol/tank/vms/win11-x"}}]},
	 {"id":3,"name":"legacy","uuid":"99999999-2222-3333-4444-555555555555","description":"","devices":[
	   {"id":6,"vm":3,"attributes":{"dtype":"RAW","path":"/mnt/tank/vms/legacy.img"}}]}]`), &f.vms); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/current" {
			http.NotFound(w, r)
			return
		}
		websocket.Handler(f.serve).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeNAS) serve(ws *websocket.Conn) {
	authed := false
	for {
		var req struct {
			ID     int64             `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := websocket.JSON.Receive(ws, &req); err != nil {
			return
		}
		// A notification first, which the client must skip.
		_ = websocket.JSON.Send(ws, map[string]any{"jsonrpc": "2.0", "method": "collection_update", "params": map[string]any{"msg": "changed"}})
		f.mu.Lock()
		f.calls = append(f.calls, req.Method)
		var result any
		var rerr string
		switch {
		case req.Method == "auth.login_ex":
			var a map[string]string
			_ = json.Unmarshal(req.Params[0], &a)
			if a["mechanism"] == "API_KEY_PLAIN" && a["username"] == "truenas_admin" && a["api_key"] == f.key {
				authed = true
				result = map[string]any{"response_type": "SUCCESS"}
			} else {
				result = map[string]any{"response_type": "AUTH_ERR"}
			}
		case !authed:
			rerr = "[ENOTAUTHENTICATED] not authenticated"
		case f.fail[req.Method] != "":
			rerr = f.fail[req.Method]
		default:
			result, rerr = f.handle(req.Method, req.Params)
		}
		f.mu.Unlock()
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != "" {
			errname := ""
			if strings.Contains(rerr, "ENOENT") {
				errname = "ENOENT"
			}
			resp["error"] = map[string]any{"code": -32001, "message": "Method call error", "data": map[string]any{"errname": errname, "reason": rerr}}
		} else {
			resp["result"] = result
		}
		if err := websocket.JSON.Send(ws, resp); err != nil {
			return
		}
	}
}

func (f *fakeNAS) handle(method string, params []json.RawMessage) (any, string) {
	idParam := func() int64 {
		var n int64
		_ = json.Unmarshal(params[0], &n)
		return n
	}
	switch method {
	case "vm.query":
		var out []map[string]any
		for _, vm := range f.vms {
			id := int64(vm["id"].(float64))
			if len(params) > 0 {
				var filters [][]any
				_ = json.Unmarshal(params[0], &filters)
				if len(filters) == 1 && int64(filters[0][2].(float64)) != id {
					continue
				}
			}
			c := map[string]any{}
			for k, v := range vm {
				c[k] = v
			}
			c["status"] = map[string]any{"state": f.state[id], "pid": nil, "domain_state": f.state[id]}
			out = append(out, c)
		}
		return out, ""
	case "vm.status":
		return map[string]any{"state": f.state[idParam()]}, ""
	case "vm.poweroff":
		f.state[idParam()] = "STOPPED"
		return nil, ""
	case "vm.suspend":
		f.state[idParam()] = "SUSPENDED"
		return true, ""
	case "vm.resume":
		f.state[idParam()] = "RUNNING"
		return true, ""
	case "vm.start":
		f.state[idParam()] = "RUNNING"
		f.jobs++ // pretend start is a job, to exercise core.get_jobs
		return f.jobs, ""
	case "core.get_jobs":
		return []map[string]any{{"id": f.jobs, "state": "SUCCESS"}}, ""
	case "pool.snapshot.create":
		var a map[string]any
		_ = json.Unmarshal(params[0], &a)
		f.txg++
		id := fmt.Sprintf("%s@%s", a["dataset"], a["name"])
		f.snaps[id] = f.txg
		return map[string]any{"id": id}, ""
	case "pool.snapshot.query":
		var filters [][]string
		_ = json.Unmarshal(params[0], &filters)
		var out []map[string]any
		for id, txg := range f.snaps {
			ds, _, _ := strings.Cut(id, "@")
			if filters[0][0] == "id" && id == filters[0][2] || filters[0][0] == "dataset" && ds == filters[0][2] {
				out = append(out, map[string]any{"id": id, "createtxg": fmt.Sprint(txg)})
			}
		}
		return out, ""
	case "pool.snapshot.rollback":
		var id string
		var opts map[string]bool
		_ = json.Unmarshal(params[0], &id)
		_ = json.Unmarshal(params[1], &opts)
		f.calls[len(f.calls)-1] += fmt.Sprintf("(%s,recursive=%v)", id, opts["recursive"])
		return nil, ""
	case "pool.snapshot.delete":
		var id string
		_ = json.Unmarshal(params[0], &id)
		delete(f.snaps, id)
		return true, ""
	}
	return nil, "[EINVAL] unknown method " + method
}

func (f *fakeNAS) called() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c != "auth.login_ex" {
			out = append(out, c)
		}
	}
	f.calls = nil
	return strings.Join(out, " ")
}

func provider(t *testing.T, srv *httptest.Server, extra string) *Provider {
	t.Helper()
	settings := fmt.Sprintf(`{"address":%q,"username":"truenas_admin","insecure":true%s}`, srv.Listener.Addr().String(), extra)
	p, err := Open(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(settings)}, []byte(`{"api_key":"1-secretkey"}`))
	if err != nil {
		t.Fatal(err)
	}
	p.pollInterval = time.Millisecond
	p.startTimeout = time.Second
	return p
}

func TestOpenValidation(t *testing.T) {
	for _, tc := range []struct{ settings, secret, err string }{
		{`{"username":"u"}`, `{"api_key":"k"}`, "address"},
		{`{"address":"nas/x","username":"u"}`, `{"api_key":"k"}`, "address"},
		{`{"address":"nas"}`, `{"api_key":"k"}`, "username"},
		{`{"address":"nas","username":"u"}`, `{}`, "api_key"},
		{`{"address":"nas","username":"u","api_version":"v2.0/../x"}`, `{"api_key":"k"}`, "api_version"},
	} {
		if _, err := New(snapshot.ProviderConfig{Settings: json.RawMessage(tc.settings)}, []byte(tc.secret)); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v", tc.settings, err)
		}
	}
	p, err := Open(snapshot.ProviderConfig{Settings: json.RawMessage(`{"address":"https://nas.lan/","username":"u"}`)}, []byte(`{"api_key":"k"}`))
	if err != nil || p.settings.Address != "nas.lan" || p.settings.APIVersion != "current" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestLoginAndLocate(t *testing.T) {
	f, srv := newFakeNAS(t)
	p := provider(t, srv, "")
	if err := p.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	vms, err := p.ListVMs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vms) != 3 || strings.Join(vms[0].Zvols, ",") != "tank/vms/web1-a1b2,tank/vms/web1-data" ||
		vms[0].MACs[0] != "00:a0:98:12:34:56" || vms[1].Zvols[0] != "tank/vms/win11-x" || vms[2].Unsupported[0] != "/mnt/tank/vms/legacy.img" {
		t.Fatalf("%+v", vms)
	}
	for _, tc := range []struct {
		t    snapshot.Target
		want string
		err  error
	}{
		{snapshot.Target{Hostname: "web1.lab.example"}, "web1", nil},
		{snapshot.Target{Hostname: "win-11", Address: "10.0.0.5"}, "win11", nil}, // '-' ignored
		{snapshot.Target{VMID: "2"}, "win11", nil},
		{snapshot.Target{VMID: "0f6c2f1e-aaaa-4bbb-8ccc-ddddeeeeffff"}, "web1", nil},
		{snapshot.Target{VMID: "00-A0-98-12-34-56"}, "web1", nil},
		{snapshot.Target{VMName: "WEB1"}, "web1", nil},
		{snapshot.Target{Address: "10.0.0.5"}, "", snapshot.ErrVMNotFound},
	} {
		ref, err := p.Locate(context.Background(), tc.t)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%+v: %v", tc.t, err)
			}
			continue
		}
		if err != nil || ref.Name != tc.want {
			t.Errorf("%+v: %+v %v", tc.t, ref, err)
		}
	}

	f.key = "other"
	if err := p.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "AUTH_ERR") {
		t.Fatalf("bad key: %v", err)
	}
}

func TestSnapshotRevertDelete(t *testing.T) {
	f, srv := newFakeNAS(t)
	p := provider(t, srv, `,"suspend_vm":true`)
	ref, err := p.Snapshot(context.Background(), snapshot.VMRef{Kind: Kind, ID: "1", Name: "web1"}, "pw-1-web1", snapshot.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.called(); got != "vm.query vm.suspend pool.snapshot.create pool.snapshot.create vm.resume" {
		t.Fatalf("calls %s", got)
	}
	if len(ref.Disks) != 2 || ref.Disks[1].SnapshotID != "tank/vms/web1-data@pw-1-web1" || ref.Extra["power_state"] != "RUNNING" || f.state[1] != "RUNNING" {
		t.Fatalf("%+v state %s", ref, f.state[1])
	}

	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	want := "pool.snapshot.query pool.snapshot.query pool.snapshot.query pool.snapshot.query vm.query vm.poweroff vm.status " +
		"pool.snapshot.rollback(tank/vms/web1-a1b2@pw-1-web1,recursive=false) pool.snapshot.rollback(tank/vms/web1-data@pw-1-web1,recursive=false) " +
		"vm.start core.get_jobs vm.status"
	if got := f.called(); got != want {
		t.Fatalf("calls\n got %s\nwant %s", got, want)
	}

	// A periodic task takes a newer snapshot: revert refuses before the
	// VM is touched...
	f.txg++
	f.snaps["tank/vms/web1-a1b2@auto-2026-12-11"] = f.txg
	err = p.Revert(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "auto-2026-12-11") || strings.Contains(f.called(), "poweroff") {
		t.Fatalf("err %v", err)
	}
	// ...unless force_rollback.
	p.settings.ForceRollback = true
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if got := f.called(); !strings.Contains(got, "recursive=true") {
		t.Fatalf("calls %s", got)
	}

	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.snaps["tank/vms/web1-data@pw-1-web1"]; ok {
		t.Fatal("not deleted")
	}
	if err := p.Delete(context.Background(), ref); err != nil { // idempotent
		t.Fatal(err)
	}
	// Gone snapshot: revert refuses.
	if err := p.Revert(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("err %v", err)
	}
}

func TestSnapshotUnsupportedAndErrors(t *testing.T) {
	f, srv := newFakeNAS(t)
	p := provider(t, srv, "")
	if _, err := p.Snapshot(context.Background(), snapshot.VMRef{ID: "3"}, "n", snapshot.Options{}); !errors.Is(err, snapshot.ErrUnsupported) {
		t.Fatalf("raw: %v", err)
	}
	if _, err := p.Snapshot(context.Background(), snapshot.VMRef{ID: "42"}, "n", snapshot.Options{}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// A stopped VM is snapshotted without suspend and not started on revert.
	ref, err := p.Snapshot(context.Background(), snapshot.VMRef{ID: "2"}, "n", snapshot.Options{Quiesce: true})
	if err != nil || ref.Extra["suspended"] != "" {
		t.Fatalf("%+v %v", ref, err)
	}
	f.called()
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if got := f.called(); strings.Contains(got, "vm.start") || strings.Contains(got, "poweroff") {
		t.Fatalf("calls %s", got)
	}
	f.fail["pool.snapshot.create"] = "[EFAULT] out of space"
	if _, err := p.Snapshot(context.Background(), snapshot.VMRef{ID: "2"}, "m", snapshot.Options{}); err == nil || !strings.Contains(err.Error(), "out of space") {
		t.Fatalf("err %v", err)
	}
}

func TestCancel(t *testing.T) {
	_, srv := newFakeNAS(t)
	p := provider(t, srv, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Test(ctx); err == nil {
		t.Fatal("cancelled context succeeded")
	}
}
