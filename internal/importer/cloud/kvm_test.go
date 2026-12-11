package cloud

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snapkvm "github.com/wilminator/patchwright/internal/snapshot/kvm"
	snaptruenas "github.com/wilminator/patchwright/internal/snapshot/truenas"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// kvmList is what the kvm list script prints for a running guest with an
// agent, a running guest without one, and a shut-off domain.
const kvmList = `===PW-DOM 4dea22b3-1d52-d8f3-2516-782e98ab3fa0
===PW-SEC info
Name:           web1
State:          running
===PW-SEC xml
<domain><name>web1</name><uuid>4dea22b3-1d52-d8f3-2516-782e98ab3fa0</uuid></domain>
===PW-SEC addr
 eth0       52:54:00:4b:1c:9e    ipv6         2001:db8::31/64
 eth0       52:54:00:4b:1c:9e    ipv4         192.168.122.31/24
===PW-SEC hostname
web1.lab.example
===PW-DOM 9f1c0b6e-2a7d-4c55-8e3b-1d2f3a4b5c6d
===PW-SEC info
Name:           appliance
State:          running
===PW-DOM 11111111-2222-3333-4444-555555555555
===PW-SEC info
Name:           old
State:          shut off
`

func TestKVM(t *testing.T) {
	tr := fake.New(transport.SSH).On("kvm-list", fake.Response{Stdout: kvmList})
	snapkvm.SetConnector(func(_ context.Context, id int64) (transport.Transport, error) {
		if id != 7 {
			t.Errorf("connector asked for server %d", id)
		}
		return tr, nil
	})
	defer snapkvm.SetConnector(nil)

	env := envWith(snapshot.ProviderConfig{Kind: "kvm", Settings: json.RawMessage(`{"host_server_id":7}`)}, "")
	src, err := buildKVM(context.Background(), importer.SourceConfig{Kind: "kvm", ProviderID: id(3),
		Settings: json.RawMessage(`{"name":"hostname","tags":["lab"]}`)}, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Commands) != 0 {
		t.Fatal("builder contacted the host")
	}
	cs, err := src.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("%+v", cs)
	}
	web := cs[0]
	if web.Name != "web1.lab.example" || web.Address != "192.168.122.31" || web.SourceID != "4dea22b3-1d52-d8f3-2516-782e98ab3fa0" ||
		web.Origin != "kvm" || web.Target == nil || web.Target.ProviderID != 3 || web.Target.VMID != web.SourceID || web.Target.VMName != "web1" ||
		strings.Join(web.Tags, ",") != "kvm,lab" {
		t.Fatalf("web %+v", web)
	}
	// No agent, no lease: the domain name stands in for both.
	if a := cs[1]; a.Name != "appliance" || a.Address != "appliance" {
		t.Fatalf("appliance %+v", a)
	}

	if _, err := buildKVM(context.Background(), importer.SourceConfig{Kind: "kvm", ProviderID: id(3),
		Settings: json.RawMessage(`{"name":"bogus"}`)}, env); err == nil {
		t.Fatal("bad name mode accepted")
	}
}

type fakeNAS []snaptruenas.VM

func (f fakeNAS) ListVMs(context.Context) ([]snaptruenas.VM, error) { return f, nil }

func TestTrueNAS(t *testing.T) {
	env := envWith(snapshot.ProviderConfig{Kind: "truenas", Settings: json.RawMessage(`{"address":"nas.lan","username":"truenas_admin"}`)}, `{"api_key":"k"}`)
	built, err := buildTrueNAS(context.Background(), importer.SourceConfig{Kind: "truenas", ProviderID: id(4),
		Settings: json.RawMessage(`{"domain":"Lab.Example","include_powered_off":true}`)}, env)
	if err != nil {
		t.Fatal(err)
	}
	src := built.(*TrueNASSource)
	src.NAS = fakeNAS{
		{ID: 1, UUID: "0f6c2f1e-aaaa-4bbb-8ccc-ddddeeeeffff", Name: "Web1", Description: "Debian 13", State: "RUNNING"},
		{ID: 2, UUID: "11111111-2222-3333-4444-555555555555", Name: "win11", Description: "Windows 11 Pro", State: "STOPPED"},
	}
	cs, err := src.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("%+v", cs)
	}
	web := cs[0]
	if web.Name != "web1" || web.Address != "web1.lab.example" || web.OSFamily != "linux" || web.Origin != "truenas" ||
		web.Target == nil || web.Target.VMID != "1" || web.Target.VMName != "Web1" || web.Target.ProviderID != 4 {
		t.Fatalf("web %+v", web)
	}
	if cs[1].OSFamily != "windows" || strings.Join(cs[1].Transports, ",") != "winrm" {
		t.Fatalf("win %+v", cs[1])
	}
	src.Settings.IncludePoweredOff = false
	if cs, _ := src.Enumerate(context.Background()); len(cs) != 1 {
		t.Fatalf("powered off included: %+v", cs)
	}
}
