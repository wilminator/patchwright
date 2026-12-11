package cloud

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snaphyperv "github.com/wilminator/patchwright/internal/snapshot/hyperv"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// hypervList is what the list script prints on a host with a Windows
// guest, a Linux guest without KVP and a powered-off VM.
const hypervList = "===PW-BEGIN===\r\n" +
	`{"host":"HV01","vms":[` +
	`{"computerName":"HV01","osName":"Windows Server 2022 Datacenter","state":"Running","ips":["fe80::1c2d:3e4f:5a6b:7c8d","192.168.10.21"],"fqdn":"WEB1.corp.example.com","name":"WEB1","id":"5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a"},` +
	`{"computerName":"HV01","osName":"","state":"Running","ips":"169.254.12.4","fqdn":"","name":"build-agent","id":"0b7f6e5d-4c3b-4a29-8187-6f5e4d3c2b1a"},` +
	`{"computerName":"HV01","osName":"Ubuntu 22.04.4 LTS","state":"Off","ips":null,"fqdn":"","name":"db-old","id":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"}` +
	"]}\r\n===PW-END===\r\n"

func TestHyperV(t *testing.T) {
	tr := fake.New(transport.Agent).On("hyperv-list", fake.Response{Stdout: hypervList})
	snaphyperv.SetConnector(func(_ context.Context, id int64) (transport.Transport, error) {
		if id != 7 {
			t.Errorf("connector asked for server %d", id)
		}
		return tr, nil
	})
	defer snaphyperv.SetConnector(nil)

	env := envWith(snapshot.ProviderConfig{Kind: "hyperv", Settings: json.RawMessage(`{"host_server_id":7}`)}, "")
	src, err := buildHyperV(context.Background(), importer.SourceConfig{Kind: "hyperv", ProviderID: id(5),
		Settings: json.RawMessage(`{"tags":["lab"]}`)}, env)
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
		t.Fatalf("candidates %+v", cs)
	}
	web := cs[0]
	if web.Name != "WEB1" || web.Address != "192.168.10.21" || web.OSFamily != "windows" || strings.Join(web.Transports, ",") != "winrm" ||
		web.SourceID != "5c1e8a3e-2f6b-4b8e-9a3c-0e8f7d6c5b4a" || web.Origin != "hyperv" ||
		web.Target == nil || web.Target.ProviderID != 5 || web.Target.VMID != web.SourceID || web.Target.VMName != "WEB1" ||
		strings.Join(web.Tags, ",") != "hyperv-host:hv01,lab" {
		t.Fatalf("web1 %+v", web)
	}
	// No usable IP (only APIPA) and no KVP: the VM name stands in as the
	// address and the OS is unknown.
	agent := cs[1]
	if agent.Address != "build-agent" || agent.OSFamily != "" || len(agent.Transports) != 0 {
		t.Fatalf("build-agent %+v", agent)
	}

	// Hostname mode and powered-off VMs.
	src, err = buildHyperV(context.Background(), importer.SourceConfig{Kind: "hyperv", ProviderID: id(5),
		Settings: json.RawMessage(`{"include_powered_off":true,"address":"hostname","name":"hostname"}`)}, env)
	if err != nil {
		t.Fatal(err)
	}
	cs, err = src.Enumerate(context.Background())
	if err != nil || len(cs) != 3 {
		t.Fatalf("%v %+v", err, cs)
	}
	if cs[0].Name != "web1.corp.example.com" || cs[0].Address != "web1.corp.example.com" {
		t.Fatalf("hostname mode %+v", cs[0])
	}
	if cs[2].Name != "db-old" || cs[2].OSFamily != "linux" {
		t.Fatalf("powered off %+v", cs[2])
	}
}

func TestHyperVBuildErrors(t *testing.T) {
	good := envWith(snapshot.ProviderConfig{Kind: "hyperv", Settings: json.RawMessage(`{"host_server_id":7}`)}, "")
	for _, c := range []struct {
		cfg  importer.SourceConfig
		env  importer.Env
		want string
	}{
		{importer.SourceConfig{Kind: "hyperv"}, good, "provider_id"},
		{importer.SourceConfig{Kind: "hyperv", ProviderID: id(1), Settings: json.RawMessage(`{"address":"dns"}`)}, good, "address"},
		{importer.SourceConfig{Kind: "hyperv", ProviderID: id(1)},
			envWith(snapshot.ProviderConfig{Kind: "vmware", Settings: json.RawMessage(`{}`)}, ""), "vmware provider"},
		{importer.SourceConfig{Kind: "hyperv", ProviderID: id(1)},
			envWith(snapshot.ProviderConfig{Kind: "hyperv", Settings: json.RawMessage(`{}`)}, ""), "host_server_id"},
	} {
		if _, err := buildHyperV(context.Background(), c.cfg, c.env); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("err = %v, want %q", err, c.want)
		}
	}
}
