package hyperv

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/pslint"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// marked wraps a JSON document the way the scripts print it, with the
// CRLFs and a stray warning line a real Windows host produces.
func marked(js string) string {
	return "WARNING: something chatty\r\n===PW-BEGIN===\r\n" + js + "\r\n===PW-END===\r\n"
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return marked(strings.TrimSpace(string(b)))
}

// testProvider returns a provider whose transport is tr and whose waits are
// short enough for tests.
func testProvider(tr transport.Transport, s Settings) *Provider {
	return &Provider{
		settings:         s,
		dial:             func(context.Context) (transport.Transport, error) { return tr, nil },
		pollInterval:     time.Millisecond,
		heartbeatTimeout: time.Second,
		mergeWait:        time.Second,
	}
}

// params decodes the $PW parameters a script was built with.
var paramsRE = regexp.MustCompile(`FromBase64String\('([^']+)'\)`)

func params(t *testing.T, script string) map[string]any {
	t.Helper()
	m := paramsRE.FindStringSubmatch(script)
	if m == nil {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func scriptsRun(tr *fake.Transport) []string {
	var out []string
	for _, c := range tr.Commands {
		if c.Shell != transport.PowerShell {
			out = append(out, "NOT-POWERSHELL")
		}
		out = append(out, strings.TrimPrefix(firstLine(c.Script), "# pw-script: "))
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// seqTransport answers each script with the next response queued for it
// (the last one repeats), for the polling loops where fake.Transport's
// fixed responses are not enough.
type seqTransport struct {
	mu    sync.Mutex
	resp  map[string][]string // script name -> stdout
	calls []string
}

func (s *seqTransport) Kind() transport.Kind { return transport.Agent }
func (s *seqTransport) Run(_ context.Context, cmd transport.Command) (transport.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.TrimPrefix(firstLine(cmd.Script), "# pw-script: hyperv-")
	s.calls = append(s.calls, name)
	q := s.resp[name]
	if len(q) == 0 {
		return transport.Result{}, fmt.Errorf("no response for %s", name)
	}
	out := q[0]
	if len(q) > 1 {
		s.resp[name] = q[1:]
	}
	return transport.Result{Stdout: []byte(out)}, nil
}
func (s *seqTransport) Put(context.Context, string, io.Reader, fs.FileMode) error { return nil }
func (s *seqTransport) Close() error                                              { return nil }

func (s *seqTransport) count(name string) int {
	n := 0
	for _, c := range s.calls {
		if c == name {
			n++
		}
	}
	return n
}

// ---- scripts ----

func TestScriptsArePowerShell4Compatible(t *testing.T) {
	files, err := fs.Glob(scriptFS, "scripts/*.ps1")
	if err != nil || len(files) < 7 {
		t.Fatalf("embedded scripts: %v %v", files, err)
	}
	for _, f := range files {
		b, _ := scriptFS.ReadFile(f)
		for _, problem := range pslint.ScriptProblems(string(b)) {
			t.Errorf("%s: %s", f, problem)
		}
	}
}

// Every script must fit on a cmd.exe command line once encoded, because
// over SSH (and WinRM) it is sent as -EncodedCommand.
func TestScriptsFitOnCommandLine(t *testing.T) {
	for _, name := range []string{"list", "test", "snapshot", "revert", "status", "delete"} {
		s, err := buildScript(name, map[string]any{"vmId": "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a",
			"snapshotId": "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a", "name": strings.Repeat("x", 80), "start": true})
		if err != nil {
			t.Fatal(err)
		}
		line := transport.PowerShellCommandLine(transport.PreparePowerShell(s))
		if !transport.FitsCommandLine(line) {
			t.Errorf("%s: command line is %d characters", name, len(line))
		}
	}
}

// Parameters must never be spliced into the script text.
func TestScriptParamsAreEncoded(t *testing.T) {
	s, err := buildScript("snapshot", map[string]any{"name": `pre-patch'; Remove-Item C:\ -Recurse; '`})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "Remove-Item") {
		t.Fatal("parameter leaked into the script text")
	}
}

// ---- settings ----

func TestNewValidatesSettings(t *testing.T) {
	cases := []struct {
		settings, secret, want string
	}{
		{`{}`, ``, "host_server_id"},
		{`{"host_server_id": 3, "address": "hv"}`, ``, "not both"},
		{`{"address": "hv"}`, ``, "username and password"},
		{`{"address": "hv", "checkpoint_type": "memory"}`, `{"username":"u","password":"p"}`, "checkpoint_type"},
		{`{"host_server_id": 3, "heartbeat_timeout_seconds": -1}`, ``, "heartbeat_timeout_seconds"},
		{`{"host_server_id": 3, "adress": "typo"}`, ``, "unknown field"},
	}
	for _, c := range cases {
		_, err := New(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(c.settings)}, []byte(c.secret))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.settings, err, c.want)
		}
	}
	for _, ok := range []struct{ settings, secret string }{
		{`{"host_server_id": 3}`, ``},
		{`{"host_server_id": 3, "checkpoint_type": "production"}`, `{"username":"ignored"}`},
		{`{"address": "hv01", "use_http": true, "checkpoint_type": "Standard"}`, `{"username":"u","password":"p"}`},
	} {
		if _, err := New(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(ok.settings)}, []byte(ok.secret)); err != nil {
			t.Errorf("%s: %v", ok.settings, err)
		}
	}
}

func TestRegistered(t *testing.T) {
	found := false
	for _, k := range snapshot.Kinds() {
		found = found || k == Kind
	}
	if !found {
		t.Fatal("hyperv kind not registered")
	}
}

// host_server_id goes through the injected connector.
func TestHostServerConnector(t *testing.T) {
	p, err := Open(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(`{"host_server_id": 42}`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	SetConnector(nil)
	if err := p.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "connector") {
		t.Fatalf("without connector: %v", err)
	}
	tr := fake.New(transport.Agent).On("hyperv-test", fake.Response{Stdout: marked(
		`{"module":true,"host":"HV01","user":"CORP\\patchwright-svc","admin":true,"hyperVAdmin":false,"system":false,"vmCount":4}`)})
	var gotID int64
	SetConnector(func(_ context.Context, id int64) (transport.Transport, error) { gotID = id; return tr, nil })
	defer SetConnector(nil)
	if err := p.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotID != 42 {
		t.Fatalf("connector called with %d", gotID)
	}
}

// ---- Test() ----

func TestTest(t *testing.T) {
	cases := []struct {
		name, out, want string
	}{
		{"hyper-v admin", `{"module":true,"host":"HV01","user":"HV01\\pw","admin":false,"hyperVAdmin":true,"system":false,"vmCount":0}`, ""},
		{"system (agent)", `{"module":true,"host":"HV01","user":"NT AUTHORITY\\SYSTEM","admin":false,"hyperVAdmin":false,"system":true,"vmCount":2}`, ""},
		{"no module", `{"module":false,"host":"WEB7"}`, "no Hyper-V PowerShell module"},
		{"unprivileged", `{"module":true,"host":"HV01","user":"HV01\\bob","admin":false,"hyperVAdmin":false,"system":false,"vmCount":0}`, "Hyper-V Administrators"},
		{"script error", `{"error":"Access is denied."}`, "Hyper-V Administrators"},
	}
	for _, c := range cases {
		tr := fake.New(transport.WinRM).On("hyperv-test", fake.Response{Stdout: marked(c.out)})
		err := testProvider(tr, Settings{}).Test(context.Background())
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	// No markers at all (e.g. PowerShell failed to start): stderr is shown.
	tr := fake.New(transport.WinRM).On("hyperv-test", fake.Response{Stderr: "powershell.exe: not found", ExitCode: 1})
	if err := testProvider(tr, Settings{}).Test(context.Background()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("no markers: %v", err)
	}
}

// ---- Locate ----

func TestLocate(t *testing.T) {
	multi := fixture(t, "list-multi.json")
	cases := []struct {
		name   string
		target snapshot.Target
		wantID string
		want   error
	}{
		{"explicit id, braces and upper case", snapshot.Target{VMID: "{0B7F6E5D-4C3B-4A29-8187-6F5E4D3C2B1A}"}, "0b7f6e5d-4c3b-4a29-8187-6f5e4d3c2b1a", nil},
		{"explicit id wins over address", snapshot.Target{VMID: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", Address: "192.168.10.21"}, "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", nil},
		{"explicit name, case-insensitive", snapshot.Target{VMName: "DB-PRIMARY"}, "0b7f6e5d-4c3b-4a29-8187-6f5e4d3c2b1a", nil},
		{"explicit name used twice", snapshot.Target{VMName: "dup"}, "", snapshot.ErrAmbiguous},
		{"unknown id", snapshot.Target{VMID: "00000000-0000-0000-0000-000000000000"}, "", snapshot.ErrVMNotFound},
		{"guest IP", snapshot.Target{Hostname: "whatever", Address: "192.168.10.22"}, "0b7f6e5d-4c3b-4a29-8187-6f5e4d3c2b1a", nil},
		{"guest IP from a bare-string ips value", snapshot.Target{Address: "192.168.10.30"}, "11111111-2222-4333-8444-555555555555", nil},
		{"KVP FQDN by short hostname", snapshot.Target{Hostname: "web1", Address: "10.9.9.9"}, "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a", nil},
		{"KVP FQDN by FQDN address", snapshot.Target{Hostname: "x", Address: "web1.corp.example.com"}, "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a", nil},
		{"VM name fallback", snapshot.Target{Hostname: "template-2019"}, "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", nil},
		// Two FQDNs that only share a first label do not match, so this
		// falls through to VM names, where "dup" names two VMs.
		{"hostname matching two VM names", snapshot.Target{Hostname: "dup.other.example"}, "", snapshot.ErrAmbiguous},
		{"nothing matches", snapshot.Target{Hostname: "mail", Address: "10.0.0.1"}, "", snapshot.ErrVMNotFound},
	}
	for _, c := range cases {
		tr := fake.New(transport.WinRM).On("hyperv-list", fake.Response{Stdout: multi})
		ref, err := testProvider(tr, Settings{}).Locate(context.Background(), c.target)
		if c.want != nil {
			if !errors.Is(err, c.want) {
				t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
			}
			continue
		}
		if err != nil || ref.ID != c.wantID || ref.Kind != Kind {
			t.Errorf("%s: ref = %+v, err = %v", c.name, ref, err)
		}
		if err == nil && ref.Extra["host"] != "HV01" {
			t.Errorf("%s: host = %q", c.name, ref.Extra["host"])
		}
	}
}

// Windows PowerShell unwraps a one-VM list to a bare object and a one-IP
// list to a bare string; the client Hyper-V laptop case.
func TestLocateSingleVMShape(t *testing.T) {
	tr := fake.New(transport.Agent).On("hyperv-list", fake.Response{Stdout: fixture(t, "list-single.json")})
	p := testProvider(tr, Settings{})
	vms, err := p.ListVMs(context.Background())
	if err != nil || len(vms) != 1 {
		t.Fatalf("vms = %+v, err = %v", vms, err)
	}
	if vms[0].ID != "d3f1a2b4-c5d6-4e7f-8091-a2b3c4d5e6f7" || len(vms[0].IPs) != 1 || vms[0].Host != "LAPTOP-7Q2K" {
		t.Fatalf("vm = %+v", vms[0])
	}
	ref, err := p.Locate(context.Background(), snapshot.Target{Hostname: "testvm", Address: "172.27.144.5"})
	if err != nil || ref.Name != "WinDev2407Eval" {
		t.Fatalf("ref = %+v, err = %v", ref, err)
	}
	ref, err = p.Locate(context.Background(), snapshot.Target{Hostname: "windev2407eval"})
	if err != nil || ref.ID != "d3f1a2b4-c5d6-4e7f-8091-a2b3c4d5e6f7" {
		t.Fatalf("by hostname: ref = %+v, err = %v", ref, err)
	}
}

func TestListEmptyAndError(t *testing.T) {
	tr := fake.New(transport.WinRM).On("hyperv-list", fake.Response{Stdout: marked(`{"host":"HV01","vms":[]}`)})
	if vms, err := testProvider(tr, Settings{}).ListVMs(context.Background()); err != nil || len(vms) != 0 {
		t.Fatalf("empty: %v %v", vms, err)
	}
	tr = fake.New(transport.WinRM).On("hyperv-list", fake.Response{Stdout: marked(`{"host":"HV01","vms":null}`)})
	if vms, err := testProvider(tr, Settings{}).ListVMs(context.Background()); err != nil || len(vms) != 0 {
		t.Fatalf("null: %v %v", vms, err)
	}
	tr = fake.New(transport.WinRM).On("hyperv-list", fake.Response{Stdout: marked(
		`{"error":"The term 'Hyper-V\\Get-VM' is not recognized as the name of a cmdlet"}`)})
	if _, err := testProvider(tr, Settings{}).ListVMs(context.Background()); err == nil || !strings.Contains(err.Error(), "module is missing") {
		t.Fatalf("missing module: %v", err)
	}
}

// ---- Snapshot ----

func TestSnapshot(t *testing.T) {
	tr := fake.New(transport.WinRM).On("hyperv-snapshot", fake.Response{Stdout: marked(
		`{"snapshotId":"a1b2c3d4-0000-4000-8000-000000000001","name":"pw-12 pre-patch","state":"Running","checkpointType":"ProductionOnly","created":"2026-12-11T09:30:00.1234567Z"}`)})
	p := testProvider(tr, Settings{CheckpointType: "ProductionOnly"})
	vm := snapshot.VMRef{Kind: Kind, ID: "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a", Name: "WEB1"}
	ref, err := p.Snapshot(context.Background(), vm, "pw-12 pre-patch", snapshot.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if ref.ID != "a1b2c3d4-0000-4000-8000-000000000001" || ref.Kind != Kind || ref.VM.ID != vm.ID ||
		ref.Extra["power_state"] != "Running" || ref.Extra["checkpoint_type"] != "ProductionOnly" {
		t.Fatalf("ref = %+v", ref)
	}
	if !ref.CreatedAt.Equal(time.Date(2026, 12, 11, 9, 30, 0, 123456700, time.UTC)) {
		t.Fatalf("created = %v", ref.CreatedAt)
	}
	got := params(t, tr.Commands[0].Script)
	if got["vmId"] != vm.ID || got["name"] != "pw-12 pre-patch" || got["checkpointType"] != "ProductionOnly" {
		t.Fatalf("params = %v", got)
	}
}

func TestSnapshotErrors(t *testing.T) {
	vm := snapshot.VMRef{Kind: Kind, ID: "x"}
	tr := fake.New(transport.WinRM).On("hyperv-snapshot", fake.Response{Stdout: marked(`{"notFound":"vm"}`)})
	if _, err := testProvider(tr, Settings{}).Snapshot(context.Background(), vm, "n", snapshot.Options{}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Fatalf("not found: %v", err)
	}
	tr = fake.New(transport.WinRM).On("hyperv-snapshot", fake.Response{Stdout: marked(
		`{"error":"Checkpoint operation failed. Could not create backup checkpoint for virtual machine 'WEB1': The Volume Shadow Copy Service failed."}`)})
	if _, err := testProvider(tr, Settings{}).Snapshot(context.Background(), vm, "n", snapshot.Options{}); err == nil || !strings.Contains(err.Error(), "Volume Shadow Copy") {
		t.Fatalf("vss failure: %v", err)
	}
}

// ---- Revert ----

const statusRunningOK = `{"id":"v","name":"WEB1","state":"Running","heartbeat":"OkApplicationsUnknown","operationalStatus":["Ok"]}`

func TestRevertRestartsAndWaitsForHeartbeat(t *testing.T) {
	tr := &seqTransport{resp: map[string][]string{
		"revert": {marked(`{"id":"v","name":"WEB1","state":"Running","heartbeat":"NoContact","operationalStatus":"Ok","started":true}`)},
		"status": {
			marked(`{"id":"v","name":"WEB1","state":"Running","heartbeat":"NoContact","operationalStatus":"Ok"}`),
			marked(`{"id":"v","name":"WEB1","state":"Running","heartbeat":"NoContact","operationalStatus":["Ok"]}`),
			marked(statusRunningOK),
		},
	}}
	p := testProvider(tr, Settings{})
	snap := snapshot.SnapshotRef{Kind: Kind, ID: "c1", VM: snapshot.VMRef{ID: "v"}, Extra: map[string]string{"power_state": "Running"}}
	if err := p.Revert(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if tr.count("status") != 3 {
		t.Fatalf("calls = %v", tr.calls)
	}
}

func TestRevertPassesStartFlag(t *testing.T) {
	for _, c := range []struct {
		state string
		start bool
	}{{"Running", true}, {"Off", false}, {"", false}} {
		tr := fake.New(transport.WinRM).
			On("hyperv-revert", fake.Response{Stdout: marked(`{"id":"v","state":"Off","heartbeat":"","started":false}`)}).
			On("hyperv-status", fake.Response{Stdout: marked(statusRunningOK)})
		snap := snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}, Extra: map[string]string{"power_state": c.state}}
		if err := testProvider(tr, Settings{}).Revert(context.Background(), snap); err != nil {
			t.Fatal(err)
		}
		got := params(t, tr.Commands[0].Script)
		if got["start"] != c.start || got["snapshotId"] != "c1" || got["vmId"] != "v" {
			t.Errorf("%q: params = %v", c.state, got)
		}
		// Only a VM that was running is waited for.
		want := []string{"hyperv-revert"}
		if c.start {
			want = append(want, "hyperv-status")
		}
		if s := scriptsRun(tr); strings.Join(s, ",") != strings.Join(want, ",") {
			t.Errorf("%q: scripts = %v", c.state, s)
		}
	}
}

func TestRevertHeartbeatTimeout(t *testing.T) {
	tr := &seqTransport{resp: map[string][]string{
		"revert": {marked(`{"id":"v","state":"Running","heartbeat":"NoContact","started":true}`)},
		"status": {marked(`{"id":"v","state":"Running","heartbeat":"NoContact","operationalStatus":"Ok"}`)},
	}}
	p := testProvider(tr, Settings{})
	p.heartbeatTimeout = 30 * time.Millisecond
	snap := snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}, Extra: map[string]string{"power_state": "Running"}}
	err := p.Revert(context.Background(), snap)
	if !errors.Is(err, ErrHeartbeatTimeout) || !strings.Contains(err.Error(), "Running/NoContact") {
		t.Fatalf("err = %v", err)
	}
	// skip_heartbeat returns right after the restore.
	tr = &seqTransport{resp: map[string][]string{"revert": {marked(`{"id":"v","state":"Running","started":true}`)}}}
	p = testProvider(tr, Settings{SkipHeartbeat: true})
	if err := p.Revert(context.Background(), snap); err != nil || tr.count("status") != 0 {
		t.Fatalf("skip: %v %v", err, tr.calls)
	}
}

func TestRevertCheckpointGone(t *testing.T) {
	tr := fake.New(transport.WinRM).On("hyperv-revert", fake.Response{Stdout: marked(`{"notFound":"checkpoint"}`)})
	err := testProvider(tr, Settings{}).Revert(context.Background(), snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}})
	if err == nil || !strings.Contains(err.Error(), "checkpoint not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestHeartbeatOK(t *testing.T) {
	for hb, want := range map[string]bool{
		"OkApplicationsHealthy": true, "OkApplicationsUnknown": true, "Disabled": true, "": true,
		"NoContact": false, "LostCommunication": false, "Error": false, "Paused": false,
	} {
		if heartbeatOK(hb) != want {
			t.Errorf("%q: want %v", hb, want)
		}
	}
}

// ---- Delete ----

func TestDeleteWaitsForMerge(t *testing.T) {
	tr := &seqTransport{resp: map[string][]string{
		"delete": {marked(`{"id":"v","state":"Running","heartbeat":"OkApplicationsHealthy","operationalStatus":["Ok","MergingDisks"]}`)},
		"status": {
			marked(`{"id":"v","state":"Running","operationalStatus":["Ok","MergingDisks"],"checkpointExists":false}`),
			marked(`{"id":"v","state":"Running","operationalStatus":"Ok","checkpointExists":false}`),
		},
	}}
	if err := testProvider(tr, Settings{}).Delete(context.Background(), snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}}); err != nil {
		t.Fatal(err)
	}
	if tr.count("status") != 2 {
		t.Fatalf("calls = %v", tr.calls)
	}
}

func TestDeleteIdempotentAndMergeTimeout(t *testing.T) {
	for _, nf := range []string{"checkpoint", "vm"} {
		tr := fake.New(transport.WinRM).On("hyperv-delete", fake.Response{Stdout: marked(`{"notFound":"` + nf + `"}`)})
		if err := testProvider(tr, Settings{}).Delete(context.Background(), snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}}); err != nil {
			t.Errorf("%s gone: %v", nf, err)
		}
		if len(tr.Commands) != 1 {
			t.Errorf("%s gone: polled anyway", nf)
		}
	}
	// A merge that outlasts mergeWait is not an error.
	tr := fake.New(transport.WinRM).
		On("hyperv-delete", fake.Response{Stdout: marked(`{"id":"v","operationalStatus":"MergingDisks"}`)}).
		On("hyperv-status", fake.Response{Stdout: marked(`{"id":"v","operationalStatus":["MergingDisks"],"checkpointExists":false}`)})
	p := testProvider(tr, Settings{})
	p.mergeWait = 20 * time.Millisecond
	if err := p.Delete(context.Background(), snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}}); err != nil {
		t.Fatalf("merge timeout: %v", err)
	}
	// A real failure is reported.
	tr = fake.New(transport.WinRM).On("hyperv-delete", fake.Response{Stdout: marked(`{"error":"The operation cannot be performed while the object is in use."}`)})
	if err := testProvider(tr, Settings{}).Delete(context.Background(), snapshot.SnapshotRef{ID: "c1", VM: snapshot.VMRef{ID: "v"}}); err == nil {
		t.Fatal("want error")
	}
}

func TestPSListShapes(t *testing.T) {
	for in, want := range map[string]int{
		`null`: 0, `[]`: 0, `"a"`: 1, `["a","b"]`: 2, `{"value":["a","b","c"],"Count":3}`: 3,
	} {
		var l psList[string]
		if err := json.Unmarshal([]byte(in), &l); err != nil || len(l) != want {
			t.Errorf("%s: %v %v", in, l, err)
		}
	}
}
