package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"
	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/simulator"
	vimtypes "github.com/vmware/govmomi/vim25/types"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
)

// envWith serves one snapshot provider config + secret.
func envWith(p snapshot.ProviderConfig, secret string) importer.Env {
	return importer.Env{Provider: func(_ context.Context, id int64) (snapshot.ProviderConfig, []byte, error) {
		p.ID = id
		return p, []byte(secret), nil
	}}
}

func id(v int64) *int64 { return &v }

// ---- AWS ----

type fakeEC2 struct {
	pages [][]types.Instance
	input []*ec2.DescribeInstancesInput
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.input = append(f.input, in)
	i := 0
	if in.NextToken != nil {
		i = int((*in.NextToken)[0] - '0')
	}
	out := &ec2.DescribeInstancesOutput{Reservations: []types.Reservation{{Instances: f.pages[i]}}}
	if i+1 < len(f.pages) {
		out.NextToken = awssdk.String(string(rune('0' + i + 1)))
	}
	return out, nil
}

func TestAWS(t *testing.T) {
	src, err := buildAWS(context.Background(), importer.SourceConfig{Kind: "aws", ProviderID: id(4),
		Settings: json.RawMessage(`{"include_stopped":true,"tag_filters":{"Env":["prod"],"Patch":[]},"tag_keys":["Env"],"group_tag":"PatchGroup","tags":["aws"]}`)},
		envWith(snapshot.ProviderConfig{Kind: "aws", Settings: json.RawMessage(`{"region":"us-east-1"}`)}, ""))
	if err != nil {
		t.Fatal(err)
	}
	a := src.(*AWSSource)
	fake := &fakeEC2{pages: [][]types.Instance{
		{{InstanceId: awssdk.String("i-1"), PrivateIpAddress: awssdk.String("10.0.0.1"), Platform: types.PlatformValuesWindows,
			PlatformDetails: awssdk.String("Windows"), Tags: []types.Tag{{Key: awssdk.String("Name"), Value: awssdk.String("win01")},
				{Key: awssdk.String("Env"), Value: awssdk.String("prod")}, {Key: awssdk.String("PatchGroup"), Value: awssdk.String("wave1")}}}},
		{{InstanceId: awssdk.String("i-2"), PrivateIpAddress: awssdk.String("10.0.0.2"), PlatformDetails: awssdk.String("Red Hat Enterprise Linux")}},
	}}
	var regions []string
	a.ClientFor = func(_ context.Context, r string) (EC2API, error) { regions = append(regions, r); return fake, nil }
	cs, err := a.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || strings.Join(regions, ",") != "us-east-1" || len(fake.input) != 2 {
		t.Fatalf("cands %+v regions %v calls %d", cs, regions, len(fake.input))
	}
	// Server-side filters: state running+stopped, tag value, tag presence.
	var fs []string
	for _, f := range fake.input[0].Filters {
		fs = append(fs, *f.Name+"="+strings.Join(f.Values, "|"))
	}
	joined := strings.Join(fs, " ")
	for _, w := range []string{"instance-state-name=running|stopped", "tag:Env=prod", "tag-key=Patch"} {
		if !strings.Contains(joined, w) {
			t.Errorf("filters %s missing %s", joined, w)
		}
	}
	w := cs[0]
	if w.Name != "win01" || w.Address != "10.0.0.1" || w.OSFamily != "windows" || strings.Join(w.Transports, ",") != "winrm" ||
		strings.Join(w.Tags, ",") != "Env:prod,aws" || strings.Join(w.Groups, ",") != "wave1" ||
		w.Target == nil || w.Target.ProviderID != 4 || w.Target.VMID != "i-1" || w.Target.Region != "us-east-1" || w.Key != "i-1" {
		t.Errorf("win01 %+v %+v", w, w.Target)
	}
	if l := cs[1]; l.Name != "i-2" || l.OSFamily != "linux" || l.OSName != "Red Hat Enterprise Linux" {
		t.Errorf("i-2 %+v", l)
	}

	// Wrong provider kind and bad address mode are rejected at build.
	if _, err := buildAWS(context.Background(), importer.SourceConfig{Kind: "aws", ProviderID: id(1)},
		envWith(snapshot.ProviderConfig{Kind: "azure"}, "")); err == nil {
		t.Error("accepted azure provider")
	}
	if _, err := buildAWS(context.Background(), importer.SourceConfig{Kind: "aws", ProviderID: id(1), Settings: json.RawMessage(`{"address":"mac"}`)},
		envWith(snapshot.ProviderConfig{Kind: "aws", Settings: json.RawMessage(`{"region":"x"}`)}, "")); err == nil {
		t.Error("accepted bad address")
	}
}

// ---- Azure ----

type fakeAzure struct {
	vms  []armcompute.VirtualMachine
	nics []armnetwork.Interface
}

func (f *fakeAzure) ListVMs(context.Context) ([]armcompute.VirtualMachine, error) { return f.vms, nil }
func (f *fakeAzure) ListNICs(context.Context) ([]armnetwork.Interface, error)     { return f.nics, nil }

func azVM(rg, name, computer string, os armcompute.OperatingSystemTypes, nicIDs ...string) armcompute.VirtualMachine {
	var nics []*armcompute.NetworkInterfaceReference
	for i, n := range nicIDs {
		nics = append(nics, &armcompute.NetworkInterfaceReference{ID: to.Ptr(n),
			Properties: &armcompute.NetworkInterfaceReferenceProperties{Primary: to.Ptr(i == 1)}})
	}
	return armcompute.VirtualMachine{
		ID:   to.Ptr("/subscriptions/s/resourceGroups/" + rg + "/providers/Microsoft.Compute/virtualMachines/" + name),
		Name: to.Ptr(name),
		Tags: map[string]*string{"env": to.Ptr("prod")},
		Properties: &armcompute.VirtualMachineProperties{
			OSProfile: &armcompute.OSProfile{ComputerName: to.Ptr(computer)},
			StorageProfile: &armcompute.StorageProfile{OSDisk: &armcompute.OSDisk{OSType: to.Ptr(os)},
				ImageReference: &armcompute.ImageReference{Offer: to.Ptr("WindowsServer"), SKU: to.Ptr("2022-datacenter")}},
			NetworkProfile: &armcompute.NetworkProfile{NetworkInterfaces: nics},
		},
	}
}

func azNIC(id, ip string) armnetwork.Interface {
	return armnetwork.Interface{ID: to.Ptr(id), Properties: &armnetwork.InterfacePropertiesFormat{
		IPConfigurations: []*armnetwork.InterfaceIPConfiguration{{Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
			PrivateIPAddress: to.Ptr(ip), Primary: to.Ptr(true)}}}}}
}

func TestAzure(t *testing.T) {
	src, err := buildAzure(context.Background(), importer.SourceConfig{Kind: "azure", ProviderID: id(2),
		Settings: json.RawMessage(`{"resource_groups":["RG-Prod"],"tag_keys":["env"]}`)},
		envWith(snapshot.ProviderConfig{Kind: "azure", Settings: json.RawMessage(`{"subscription_id":"s"}`)}, ""))
	if err != nil {
		t.Fatal(err)
	}
	a := src.(*AzureSource)
	a.API = &fakeAzure{
		vms: []armcompute.VirtualMachine{
			azVM("rg-prod", "Win01", "WIN01", armcompute.OperatingSystemTypesWindows, "/x/nic-a", "/x/NIC-B"),
			azVM("rg-prod", "lnx01", "lnx01", armcompute.OperatingSystemTypesLinux),
			azVM("rg-dev", "dev01", "dev01", armcompute.OperatingSystemTypesLinux),
		},
		nics: []armnetwork.Interface{azNIC("/x/nic-a", "10.1.0.4"), azNIC("/x/nic-b", "10.1.0.5")},
	}
	cs, err := a.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("%+v", cs)
	}
	w := cs[0]
	// Primary NIC (second one, id case differs) wins.
	if w.Name != "win01" || w.Address != "10.1.0.5" || w.OSFamily != "windows" || w.OSName != "WindowsServer 2022-datacenter" ||
		strings.Join(w.Tags, ",") != "env:prod" || w.Target.ResourceGroup != "rg-prod" || w.Target.VMName != "Win01" || w.Target.ProviderID != 2 {
		t.Errorf("win01 %+v %+v", w, w.Target)
	}
	// No NIC: falls back to the computer name.
	if l := cs[1]; l.Address != "lnx01" || l.OSFamily != "linux" {
		t.Errorf("lnx01 %+v", l)
	}
}

// ---- VMware (vcsim) ----

func TestVMwareVCSim(t *testing.T) {
	m := simulator.VPX()
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	m.Service.Listen = &url.URL{User: url.UserPassword("admin", "secret")}
	s := m.Service.NewServer()
	defer func() { s.Close(); m.Remove() }()
	ep := *s.URL
	ep.User = nil

	// Give one VM guest info as VMware Tools would, and power one off.
	cu := *s.URL
	cu.User = url.UserPassword("admin", "secret")
	c, err := govmomi.NewClient(context.Background(), &cu, true)
	if err != nil {
		t.Fatal(err)
	}
	f := find.NewFinder(c.Client, true)
	dc, _ := f.DefaultDatacenter(context.Background())
	f.SetDatacenter(dc)
	vms, err := f.VirtualMachineList(context.Background(), "*")
	if err != nil || len(vms) < 2 {
		t.Fatalf("vms %v %v", len(vms), err)
	}
	task, _ := vms[0].Reconfigure(context.Background(), vimtypes.VirtualMachineConfigSpec{ExtraConfig: []vimtypes.BaseOptionValue{
		&vimtypes.OptionValue{Key: "SET.guest.ipAddress", Value: "192.168.1.10"},
		&vimtypes.OptionValue{Key: "SET.guest.hostName", Value: "App01.corp"},
		&vimtypes.OptionValue{Key: "SET.guest.guestFamily", Value: "linuxGuest"},
	}})
	if err := task.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	off, _ := vms[1].PowerOff(context.Background())
	if err := off.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	firstName, offName := vms[0].Name(), vms[1].Name()
	c.Logout(context.Background())

	settings, _ := json.Marshal(map[string]any{"endpoint": ep.String(), "insecure": true})
	src, err := buildVMware(context.Background(), importer.SourceConfig{Kind: "vmware", ProviderID: id(3), Settings: json.RawMessage(`{"tags":["vsphere"]}`)},
		envWith(snapshot.ProviderConfig{Kind: "vmware", Settings: settings}, `{"username":"admin","password":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := src.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var app *importer.Candidate
	for i := range cs {
		if cs[i].Name == offName {
			t.Errorf("powered-off VM %s imported", offName)
		}
		if cs[i].Name == firstName {
			app = &cs[i]
		}
		if cs[i].Target == nil || cs[i].Target.VMID == "" || cs[i].SourceID == "" || cs[i].Origin != "vmware" {
			t.Errorf("incomplete candidate %+v", cs[i])
		}
	}
	if app == nil || app.Address != "192.168.1.10" || app.OSFamily != "linux" || strings.Join(app.Transports, ",") != "ssh" ||
		app.Target.InstanceUUID == "" || app.Target.ProviderID != 3 || strings.Join(app.Tags, ",") != "vsphere" {
		t.Fatalf("app01 %+v", app)
	}
}

// ---- Nutanix ----

func TestNutanix(t *testing.T) {
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/api/vmm/v4.0/ahv/config/vms" {
			w.WriteHeader(404)
			return
		}
		pages = append(pages, r.URL.Query().Get("$page"))
		if r.URL.Query().Get("$page") != "0" {
			w.Write([]byte(`{"data":[]}`))
			return
		}
		w.Write([]byte(`{"data":[
		 {"extId":"a-1","name":"DB01","powerState":"ON","guestTools":{"guestOsVersion":"Windows Server 2019"},
		  "nics":[{"nicNetworkInfo":{"ipv4Info":{"learnedIpAddresses":[{"value":"fe80::1"},{"value":"10.2.0.7"}]}}}]},
		 {"extId":"a-2","name":"off01","powerState":"OFF"},
		 {"extId":"a-3","name":"noip","powerState":"ON","nics":[{"networkInfo":{"ipv4Config":{"ipAddress":{"value":"10.2.0.8"}}}}]}
		]}`))
	}))
	defer srv.Close()
	settings, _ := json.Marshal(map[string]any{"endpoint": srv.URL})
	src, err := buildNutanix(context.Background(), importer.SourceConfig{Kind: "nutanix", ProviderID: id(5)},
		envWith(snapshot.ProviderConfig{Kind: "nutanix", Settings: settings}, `{"username":"admin","password":"pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := src.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || len(pages) != 1 {
		t.Fatalf("%+v pages %v", cs, pages)
	}
	if d := cs[0]; d.Name != "db01" || d.Address != "10.2.0.7" || d.OSFamily != "windows" || d.Target.VMID != "a-1" || d.Target.ProviderID != 5 {
		t.Errorf("db01 %+v", d)
	}
	if n := cs[1]; n.Address != "10.2.0.8" || n.OSFamily != "" {
		t.Errorf("noip %+v", n)
	}
}
