package kvm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// fixture reads testdata/name, replacing lines "@other.xml" with that
// file, so the list fixture can reuse the dumpxml fixtures.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		if inc, ok := strings.CutPrefix(l, "@"); ok {
			sb.WriteString(fixture(t, inc))
			continue
		}
		sb.WriteString(l + "\n")
	}
	return sb.String()
}

func testProvider(tr transport.Transport, s Settings) *Provider {
	if s.URI == "" {
		s.URI = "qemu:///system"
	}
	if s.Consistency == "" {
		s.Consistency = "auto"
	}
	if s.LVMSnapshotSize == "" {
		s.LVMSnapshotSize = "20%ORIGIN"
	}
	return &Provider{settings: s, dial: func(context.Context) (transport.Transport, error) { return tr, nil },
		pollInterval: time.Millisecond, agentTimeout: 200 * time.Millisecond}
}

func scripts(tr *fake.Transport) []string {
	var out []string
	for _, c := range tr.Commands {
		if c.Shell != transport.POSIX || !c.Sudo {
			out = append(out, "NOT-ROOT-POSIX")
		}
		first, _, _ := strings.Cut(c.Script, "\n")
		out = append(out, strings.TrimPrefix(first, "# pw-script: kvm-"))
	}
	return out
}

func TestOpenValidation(t *testing.T) {
	for _, tc := range []struct {
		settings, secret, err string
	}{
		{`{}`, ``, "host_server_id"},
		{`{"host_server_id":1,"address":"h"}`, ``, "not both"},
		{`{"address":"h"}`, `{"username":"u"}`, "password or private_key"},
		{`{"address":"h"}`, `{"username":"u","password":"p"}`, "host_key_fingerprint"},
		{`{"host_server_id":1,"consistency":"maybe"}`, ``, "consistency"},
		{`{"host_server_id":1,"lvm_snapshot_size":"10G; reboot"}`, ``, "lvm_snapshot_size"},
		{`{"host_server_id":1,"bogus":1}`, ``, "unknown field"},
	} {
		_, err := New(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(tc.settings)}, []byte(tc.secret))
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", tc.settings, err, tc.err)
		}
	}
	p, err := Open(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(`{"address":"h","host_key_fingerprint":"SHA256:x"}`)},
		[]byte(`{"username":"u","private_key":"k"}`))
	if err != nil || p.settings.URI != "qemu:///system" || p.settings.Consistency != "auto" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestListAndLocate(t *testing.T) {
	tr := fake.New(transport.SSH).On("kvm-list", fake.Response{Stdout: fixture(t, "list.txt")})
	p := testProvider(tr, Settings{})
	vms, err := p.ListVMs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vms) != 3 {
		t.Fatalf("%+v", vms)
	}
	web := vms[0]
	if web.Name != "web1" || web.State != "running" || !web.Agent || web.GuestHostname != "web1.lab.example" ||
		strings.Join(web.IPs, ",") != "192.168.122.31" || strings.Join(web.MACs, ",") != "52:54:00:4b:1c:9e" ||
		len(web.Disks) != 1 || web.Disks[0].Format != "qcow2" {
		t.Fatalf("web1 %+v", web)
	}
	if vms[1].GuestHostname != "db1" || len(vms[1].Disks) != 2 || vms[2].State != "shut off" || vms[2].Agent {
		t.Fatalf("db1/old %+v %+v", vms[1], vms[2])
	}

	for _, tc := range []struct {
		target snapshot.Target
		want   string
		err    error
	}{
		{snapshot.Target{Address: "192.168.122.31"}, "web1", nil},
		{snapshot.Target{Hostname: "db1.lab.example", Address: "db1.lab.example"}, "db1", nil}, // guest hostname "db1" (short)
		{snapshot.Target{Hostname: "old-win"}, "old-win", nil},                                 // domain name
		{snapshot.Target{VMID: "52-54-00-AA-BB-01"}, "db1", nil},                               // MAC in any spelling
		{snapshot.Target{VMID: "4DEA22B3-1D52-D8F3-2516-782E98AB3FA0"}, "web1", nil},
		{snapshot.Target{VMID: "db1"}, "db1", nil},
		{snapshot.Target{VMName: "nope"}, "", snapshot.ErrVMNotFound},
		{snapshot.Target{Address: "10.9.9.9"}, "", snapshot.ErrVMNotFound},
	} {
		ref, err := p.Locate(context.Background(), tc.target)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%+v: err %v", tc.target, err)
			}
			continue
		}
		if err != nil || ref.Name != tc.want || ref.Kind != Kind {
			t.Errorf("%+v: %+v %v", tc.target, ref, err)
		}
	}
}

func inspectOut(t *testing.T, state, xmlFile string) string {
	return state + "\n===PW-SEC xml\n" + fixture(t, xmlFile)
}

func TestInternalSnapshotRevertDelete(t *testing.T) {
	tr := fake.New(transport.Agent).
		On("kvm-inspect", fake.Response{Stdout: inspectOut(t, "running", "web1.xml")}).
		On("kvm-snapshot-internal", fake.Response{}).
		On("kvm-revert-internal", fake.Response{}).
		On("kvm-status", fake.Response{Stdout: "running\nagent-ok\n"}).
		On("kvm-delete", fake.Response{})
	p := testProvider(tr, Settings{})
	vm := snapshot.VMRef{Kind: Kind, ID: "4dea22b3-1d52-d8f3-2516-782e98ab3fa0", Name: "web1"}
	ref, err := p.Snapshot(context.Background(), vm, "pw-1-web1-20261211T100000Z", snapshot.Options{Description: "it's a test"})
	if err != nil {
		t.Fatal(err)
	}
	if ref.Extra["method"] != "internal" || ref.Extra["power_state"] != "running" || ref.Extra["agent"] != "true" || ref.ID != ref.Name {
		t.Fatalf("%+v", ref)
	}
	snap := tr.Commands[1].Script
	if !strings.Contains(snap, `snapshot-create-as --domain '4dea22b3-1d52-d8f3-2516-782e98ab3fa0' --name 'pw-1-web1-20261211T100000Z' --description 'it'\''s a test' --atomic`) {
		t.Fatalf("script %s", snap)
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tr.Commands[2].Script, "snapshot-revert") || !strings.Contains(tr.Commands[2].Script, "--running") {
		t.Fatalf("revert %s", tr.Commands[2].Script)
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(scripts(tr), ","); got != "inspect,snapshot-internal,revert-internal,status,delete" {
		t.Fatalf("scripts %s", got)
	}
}

func TestRevertAgentTimeout(t *testing.T) {
	tr := fake.New(transport.SSH).
		On("kvm-revert-internal", fake.Response{}).
		On("kvm-status", fake.Response{Stdout: "running\n"})
	p := testProvider(tr, Settings{})
	err := p.Revert(context.Background(), snapshot.SnapshotRef{VM: snapshot.VMRef{ID: "u"}, Name: "n",
		Extra: map[string]string{"method": "internal", "power_state": "running", "agent": "true"}})
	if !errors.Is(err, ErrAgentTimeout) {
		t.Fatalf("err %v", err)
	}
	// skip_agent_wait: running is enough.
	p.settings.SkipAgentWait = true
	if err := p.Revert(context.Background(), snapshot.SnapshotRef{VM: snapshot.VMRef{ID: "u"}, Name: "n",
		Extra: map[string]string{"method": "internal", "power_state": "running", "agent": "true"}}); err != nil {
		t.Fatal(err)
	}
}

func TestStorageSnapshotRevertDelete(t *testing.T) {
	tr := fake.New(transport.SSH).
		On("kvm-inspect", fake.Response{Stdout: inspectOut(t, "running", "db1.xml")}).
		On("kvm-lvs", fake.Response{Stdout: "  LVM2_VG_NAME='vg0' LVM2_LV_NAME='db1-data' LVM2_LV_ATTR='Vwi-aotz--'\n"}).
		On("kvm-snapshot-storage", fake.Response{Stdout: "===PW-OK\n"}).
		On("kvm-revert-storage", fake.Response{Stdout: "===PW-OK\n"}).
		On("kvm-status", fake.Response{Stdout: "running\n"}).
		On("kvm-delete", fake.Response{})
	p := testProvider(tr, Settings{})
	vm := snapshot.VMRef{Kind: Kind, ID: "9f1c0b6e-2a7d-4c55-8e3b-1d2f3a4b5c6d", Name: "db1"}
	ref, err := p.Snapshot(context.Background(), vm, "pw-2-db1", snapshot.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if ref.Extra["method"] != "storage" || ref.Extra["consistency"] != "auto" || ref.Extra["agent"] != "" || len(ref.Disks) != 2 ||
		ref.Disks[0].SnapshotID != "tank/vm/db1-root@pw-2-db1" || ref.Disks[1].SnapshotID != "vg0/pw-2-db1" || ref.Disks[1].DiskID != "vg0/db1-data" {
		t.Fatalf("%+v", ref)
	}
	s := tr.Commands[2].Script
	for _, want := range []string{"domfsfreeze", "domfsthaw", `suspend "$U"`, "zfs snapshot 'tank/vm/db1-root@pw-2-db1'",
		"lvcreate -q -s -n 'pw-2-db1' 'vg0/db1-data'"} { // thin: no size
		if !strings.Contains(s, want) {
			t.Errorf("snapshot script lacks %q:\n%s", want, s)
		}
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	r := tr.Commands[3].Script
	for _, want := range []string{"-s createtxg -d 1 'tank/vm/db1-root'", "destroy \"$U\"", "zfs rollback 'tank/vm/db1-root@pw-2-db1'",
		"lvconvert -y --merge 'vg0/pw-2-db1'", `start "$U"`} {
		if !strings.Contains(r, want) {
			t.Errorf("revert script lacks %q:\n%s", want, r)
		}
	}
	// The checks come before the VM is powered off.
	if strings.Index(r, "createtxg") > strings.Index(r, "destroy") {
		t.Errorf("newer-snapshot check after power off:\n%s", r)
	}
	if strings.Contains(r, "rollback -r") {
		t.Error("rollback -r without force_rollback")
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	d := tr.Commands[len(tr.Commands)-1].Script
	if !strings.Contains(d, "zfs destroy 'tank/vm/db1-root@pw-2-db1'") || !strings.Contains(d, "lvremove -q -y 'vg0/pw-2-db1'") {
		t.Fatalf("delete %s", d)
	}

	p.settings.ForceRollback = true
	if s := p.storageRevertScript(ref, false); !strings.Contains(s, "zfs rollback -r") || strings.Contains(s, "createtxg") || strings.Contains(s, "start") {
		t.Fatalf("forced %s", s)
	}
}

func TestStorageSnapshotOptions(t *testing.T) {
	p := testProvider(nil, Settings{LVMSnapshotSize: "10G"})
	vols := []volume{{Target: "vda", LVM: "vg/root"}}
	s := p.storageSnapshotScript("u", "n", "freeze", vols)
	if !strings.Contains(s, "-L '10G'") || !strings.Contains(s, "exit 1; }") || strings.Contains(s, "suspend") {
		t.Fatalf("%s", s)
	}
	if s := p.storageSnapshotScript("u", "n", "none", vols); strings.Contains(s, "freeze") || strings.Contains(s, "suspend") {
		t.Fatalf("%s", s)
	}
	p.settings.LVMSnapshotSize = "20%ORIGIN"
	if s := p.storageSnapshotScript("u", "n", "suspend", vols); !strings.Contains(s, "-l '20%ORIGIN'") || strings.Contains(s, "freeze") {
		t.Fatalf("%s", s)
	}
}

func TestUnsupportedDisks(t *testing.T) {
	tr := fake.New(transport.SSH).On("kvm-inspect", fake.Response{Stdout: inspectOut(t, "shut off", "old.xml")})
	p := testProvider(tr, Settings{})
	_, err := p.Snapshot(context.Background(), snapshot.VMRef{ID: "11111111-2222-3333-4444-555555555555"}, "n", snapshot.Options{})
	if !errors.Is(err, snapshot.ErrUnsupported) || !strings.Contains(err.Error(), "/srv/vms/old-win.img") {
		t.Fatalf("err %v", err)
	}
	// Mixed qcow2 + block.
	d := parsedDomain{Name: "x", Disks: []Disk{{Target: "vda", Type: "file", Format: "qcow2"}, {Target: "vdb", Type: "block", Source: "/dev/zvol/t/x"}}}
	if _, _, err := p.plan(context.Background(), tr, d); !errors.Is(err, snapshot.ErrUnsupported) || !strings.Contains(err.Error(), "mixes") {
		t.Fatalf("mixed %v", err)
	}
	// Domain gone.
	tr2 := fake.New(transport.SSH).On("kvm-inspect", fake.Response{ExitCode: 1, Stderr: "error: failed to get domain 'x'"})
	if _, err := testProvider(tr2, Settings{}).Snapshot(context.Background(), snapshot.VMRef{ID: "x"}, "n", snapshot.Options{}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Fatalf("gone %v", err)
	}
}

func TestShellQuoting(t *testing.T) {
	// A hostile snapshot name stays one argument.
	tr := fake.New(transport.SSH).On("kvm-delete", fake.Response{})
	p := testProvider(tr, Settings{URI: "qemu+ssh://x/system'; reboot; '"})
	if err := p.Delete(context.Background(), snapshot.SnapshotRef{VM: snapshot.VMRef{ID: "u"}, Name: "a'; reboot; '",
		Extra: map[string]string{"method": "internal"}}); err != nil {
		t.Fatal(err)
	}
	s := tr.Commands[0].Script
	if !strings.Contains(s, `N='a'\''; reboot; '\'''`) || !strings.Contains(s, `URI='qemu+ssh://x/system'\''; reboot; '\'''`) {
		t.Fatalf("%s", s)
	}
}

func TestHostServerConnector(t *testing.T) {
	tr := fake.New(transport.Agent).On("kvm-test", fake.Response{})
	SetConnector(func(_ context.Context, id int64) (transport.Transport, error) {
		if id != 9 {
			t.Errorf("server %d", id)
		}
		return tr, nil
	})
	defer SetConnector(nil)
	p, err := New(snapshot.ProviderConfig{Kind: Kind, Settings: json.RawMessage(`{"host_server_id":9}`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	failing := fake.New(transport.Agent).On("kvm-test", fake.Response{ExitCode: 1, Stderr: "error: failed to connect to the hypervisor\nerror: authentication unavailable"})
	SetConnector(func(context.Context, int64) (transport.Transport, error) { return failing, nil })
	if err := p.Test(context.Background()); err == nil || !strings.Contains(err.Error(), "authentication unavailable") {
		t.Fatalf("err %v", err)
	}
}
