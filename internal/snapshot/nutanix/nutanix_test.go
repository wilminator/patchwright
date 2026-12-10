package nutanix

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

	"github.com/wilminator/patchwright/internal/snapshot"
)

// fakePrism is a tiny in-memory Prism Central speaking the v4 subset the
// provider uses. Tasks report RUNNING on the first poll and SUCCEEDED
// after, to exercise the polling loop.
type fakePrism struct {
	t        *testing.T
	mu       sync.Mutex
	vms      map[string]map[string]any // extId -> vm JSON
	rps      map[string]string         // rp extId -> vm extId
	tasks    map[string][]any          // task id -> [polls seen, entities]
	reverted []string
	n        int
}

func newFakePrism(t *testing.T) (*fakePrism, *httptest.Server) {
	f := &fakePrism{t: t, vms: map[string]map[string]any{}, rps: map[string]string{}, tasks: map[string][]any{}}
	nic := func(ip string) []any {
		return []any{map[string]any{"networkInfo": map[string]any{"ipv4Config": map[string]any{"ipAddress": map[string]any{"value": ip}}}}}
	}
	f.vms["vm-a"] = map[string]any{"extId": "vm-a", "name": "web1", "powerState": "ON", "nics": nic("10.0.0.1")}
	f.vms["vm-b"] = map[string]any{"extId": "vm-b", "name": "db1.corp", "powerState": "ON", "nics": []any{
		map[string]any{"nicNetworkInfo": map[string]any{"ipv4Info": map[string]any{"learnedIpAddresses": []any{map[string]any{"value": "10.0.0.2"}}}}},
	}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePrism) newTask(entities ...map[string]string) map[string]any {
	f.n++
	id := fmt.Sprintf("ZXJnb24=:task-%d", f.n)
	f.tasks[id] = []any{0, entities}
	return map[string]any{"data": map[string]any{"extId": id}}
}

func (f *fakePrism) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
		w.WriteHeader(401)
		return
	}
	if r.Method != http.MethodGet && r.Header.Get("NTNX-Request-Id") == "" {
		f.t.Errorf("%s %s without NTNX-Request-Id", r.Method, r.URL.Path)
	}
	path := strings.TrimPrefix(r.URL.Path, "/api")
	reply := func(v any, etag string) {
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	needETag := func(want string) bool {
		if r.Header.Get("If-Match") != want {
			w.WriteHeader(http.StatusPreconditionFailed)
			return false
		}
		return true
	}
	switch {
	case r.Method == "GET" && path == "/vmm/v4.0/ahv/config/vms":
		var list []any
		if r.URL.Query().Get("$page") == "0" || r.URL.Query().Get("$page") == "" {
			for _, v := range f.vms {
				list = append(list, v)
			}
		}
		reply(map[string]any{"data": list}, "")
	case strings.HasPrefix(path, "/vmm/v4.0/ahv/config/vms/"):
		rest := strings.TrimPrefix(path, "/vmm/v4.0/ahv/config/vms/")
		id, action, _ := strings.Cut(rest, "/$actions/")
		v, ok := f.vms[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		etag := "vm-etag-" + id
		switch {
		case r.Method == "GET" && action == "":
			reply(map[string]any{"data": v}, etag)
		case r.Method == "POST" && action == "revert":
			if !needETag(etag) {
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.reverted = append(f.reverted, body["vmRecoveryPointExtId"])
			v["powerState"] = "OFF" // like a crash-consistent revert
			reply(f.newTask(), "")
		case r.Method == "POST" && action == "power-on":
			if !needETag(etag) {
				return
			}
			v["powerState"] = "ON"
			reply(f.newTask(), "")
		default:
			w.WriteHeader(405)
		}
	case r.Method == "POST" && path == "/dataprotection/v4.0/config/recovery-points":
		var body struct {
			Name              string
			RecoveryPointType string
			VMRecoveryPoints  []struct {
				VMExtID string `json:"vmExtId"`
			} `json:"vmRecoveryPoints"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.n++
		rp := fmt.Sprintf("rp-%d", f.n)
		f.rps[rp] = body.VMRecoveryPoints[0].VMExtID
		reply(f.newTask(map[string]string{"extId": rp, "rel": "dataprotection:config:recovery-point"}), "")
	case strings.HasPrefix(path, "/dataprotection/v4.0/config/recovery-points/"):
		id := strings.TrimPrefix(path, "/dataprotection/v4.0/config/recovery-points/")
		vmID, ok := f.rps[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		etag := "rp-etag-" + id
		switch r.Method {
		case "GET":
			reply(map[string]any{"data": map[string]any{"extId": id, "vmRecoveryPoints": []any{map[string]any{"extId": "vrp-" + id, "vmExtId": vmID}}}}, etag)
		case "DELETE":
			if !needETag(etag) {
				return
			}
			delete(f.rps, id)
			reply(f.newTask(), "")
		}
	case r.Method == "GET" && strings.HasPrefix(path, "/prism/v4.0/config/tasks/"):
		id := strings.TrimPrefix(path, "/prism/v4.0/config/tasks/")
		t, ok := f.tasks[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		status := "RUNNING"
		if t[0].(int) > 0 {
			status = "SUCCEEDED"
		}
		t[0] = t[0].(int) + 1
		reply(map[string]any{"data": map[string]any{"status": status, "entitiesAffected": t[1]}}, "")
	default:
		w.WriteHeader(404)
	}
}

func newProvider(t *testing.T, srv *httptest.Server, password string) *Provider {
	settings, _ := json.Marshal(Settings{Endpoint: srv.URL})
	p, err := New(snapshot.ProviderConfig{Kind: snapshot.KindNutanix, Settings: settings}, []byte(`{"username":"admin","password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	np := p.(*Provider)
	np.pollInterval = time.Millisecond
	return np
}

func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	f, srv := newFakePrism(t)
	p := newProvider(t, srv, "pw")

	if err := p.Test(ctx); err != nil {
		t.Fatal(err)
	}
	if err := newProvider(t, srv, "nope").Test(ctx); err == nil {
		t.Fatal("bad password accepted")
	}

	for tg, want := range map[snapshot.Target]string{
		{Address: "10.0.0.1"}:                     "vm-a",
		{Address: "10.0.0.2"}:                     "vm-b", // learned IP, v4.1 field name
		{Hostname: "db1", Address: "db1.corp"}:    "vm-b",
		{VMID: "vm-a"}:                            "vm-a",
		{VMName: "db1.corp", Address: "10.0.0.1"}: "vm-b", // explicit name wins over IP
	} {
		ref, err := p.Locate(ctx, tg)
		if err != nil || ref.ID != want {
			t.Errorf("locate %+v: %v %+v", tg, err, ref)
		}
	}
	if _, err := p.Locate(ctx, snapshot.Target{VMID: "missing"}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Errorf("missing extId: %v", err)
	}

	ref, _ := p.Locate(ctx, snapshot.Target{Address: "10.0.0.1"})
	snap, err := p.Snapshot(ctx, ref, "pw-1-web1", snapshot.Options{})
	if err != nil || snap.ID == "" || snap.Extra["vm_recovery_point_id"] != "vrp-"+snap.ID {
		t.Fatalf("snapshot: %v %+v", err, snap)
	}
	if err := p.Revert(ctx, snap); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if len(f.reverted) != 1 || f.reverted[0] != "vrp-"+snap.ID || f.vms["vm-a"]["powerState"] != "ON" {
		t.Fatalf("after revert: %v %v", f.reverted, f.vms["vm-a"]["powerState"])
	}
	if err := p.Delete(ctx, snap); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(f.rps) != 0 {
		t.Fatal("recovery point not deleted")
	}
	if err := p.Delete(ctx, snap); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestAmbiguousName(t *testing.T) {
	f, srv := newFakePrism(t)
	f.vms["vm-c"] = map[string]any{"extId": "vm-c", "name": "web1"}
	p := newProvider(t, srv, "pw")
	if _, err := p.Locate(context.Background(), snapshot.Target{Hostname: "web1"}); !errors.Is(err, snapshot.ErrAmbiguous) {
		t.Fatalf("want ambiguous: %v", err)
	}
}
