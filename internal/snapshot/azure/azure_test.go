package azure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/wilminator/patchwright/internal/snapshot"
)

const sub = "/subscriptions/0000/resourceGroups/"

func diskID(rg, name string) string { return sub + rg + "/providers/Microsoft.Compute/disks/" + name }

// fakeAPI keeps VMs, disks and snapshots in maps keyed by "rg/name".
type fakeAPI struct {
	vms   map[string]armcompute.VirtualMachine
	disks map[string]armcompute.Disk
	snaps map[string]armcompute.Snapshot
	power map[string]string
	calls []string
}

func newFake() *fakeAPI {
	f := &fakeAPI{vms: map[string]armcompute.VirtualMachine{}, disks: map[string]armcompute.Disk{}, snaps: map[string]armcompute.Snapshot{}, power: map[string]string{}}
	f.addVM("rg1", "web1", "web1.corp.example.com")
	f.addVM("rg2", "db1", "db1")
	return f
}

func (f *fakeAPI) addVM(rg, name, computer string) {
	osd, data := name+"-os", name+"-data0"
	for _, d := range []string{osd, data} {
		f.disks[rg+"/"+d] = armcompute.Disk{ID: to.Ptr(diskID(rg, d)), Name: to.Ptr(d), Location: to.Ptr("eastus"),
			SKU: &armcompute.DiskSKU{Name: to.Ptr(armcompute.DiskStorageAccountTypesPremiumLRS)}, Zones: []*string{to.Ptr("1")}}
	}
	f.vms[rg+"/"+name] = armcompute.VirtualMachine{
		ID: to.Ptr(sub + rg + "/providers/Microsoft.Compute/virtualMachines/" + name), Name: to.Ptr(name), Location: to.Ptr("eastus"),
		Properties: &armcompute.VirtualMachineProperties{
			OSProfile: &armcompute.OSProfile{ComputerName: to.Ptr(computer)},
			StorageProfile: &armcompute.StorageProfile{
				OSDisk:    &armcompute.OSDisk{Name: to.Ptr(osd), ManagedDisk: &armcompute.ManagedDiskParameters{ID: to.Ptr(diskID(rg, osd))}},
				DataDisks: []*armcompute.DataDisk{{Lun: to.Ptr[int32](0), Name: to.Ptr(data), ManagedDisk: &armcompute.ManagedDiskParameters{ID: to.Ptr(diskID(rg, data))}}},
			},
		},
	}
	f.power[rg+"/"+name] = "running"
}

func (f *fakeAPI) GetVM(_ context.Context, rg, name string) (armcompute.VirtualMachine, error) {
	vm, ok := f.vms[rg+"/"+name]
	if !ok {
		return vm, ErrNotFound
	}
	return vm, nil
}
func (f *fakeAPI) ListVMs(context.Context) ([]armcompute.VirtualMachine, error) {
	var out []armcompute.VirtualMachine
	for _, vm := range f.vms {
		out = append(out, vm)
	}
	return out, nil
}
func (f *fakeAPI) UpdateVM(_ context.Context, rg, name string, vm armcompute.VirtualMachine) error {
	if f.power[rg+"/"+name] != "deallocated" {
		return errors.New("OS disk swap needs a deallocated VM")
	}
	f.calls = append(f.calls, "UpdateVM")
	f.vms[rg+"/"+name] = vm
	return nil
}
func (f *fakeAPI) Deallocate(_ context.Context, rg, name string) error {
	f.calls = append(f.calls, "Deallocate")
	f.power[rg+"/"+name] = "deallocated"
	return nil
}
func (f *fakeAPI) Start(_ context.Context, rg, name string) error {
	f.calls = append(f.calls, "Start")
	f.power[rg+"/"+name] = "running"
	return nil
}
func (f *fakeAPI) GetDisk(_ context.Context, rg, name string) (armcompute.Disk, error) {
	d, ok := f.disks[rg+"/"+name]
	if !ok {
		return d, ErrNotFound
	}
	return d, nil
}
func (f *fakeAPI) CreateDisk(_ context.Context, rg, name string, d armcompute.Disk) (armcompute.Disk, error) {
	f.calls = append(f.calls, "CreateDisk")
	src := *d.Properties.CreationData.SourceResourceID
	if !slices.ContainsFunc(mapsValues(f.snaps), func(s armcompute.Snapshot) bool { return *s.ID == src }) {
		return d, fmt.Errorf("source %s missing", src)
	}
	d.ID, d.Name = to.Ptr(diskID(rg, name)), to.Ptr(name)
	f.disks[rg+"/"+name] = d
	return d, nil
}
func (f *fakeAPI) DeleteDisk(_ context.Context, rg, name string) error {
	delete(f.disks, rg+"/"+name)
	return nil
}
func (f *fakeAPI) CreateSnapshot(_ context.Context, rg, name string, s armcompute.Snapshot) (armcompute.Snapshot, error) {
	f.calls = append(f.calls, "CreateSnapshot")
	if len(name) > 80 {
		return s, errors.New("name too long")
	}
	s.ID, s.Name = to.Ptr(sub+rg+"/providers/Microsoft.Compute/snapshots/"+name), to.Ptr(name)
	f.snaps[rg+"/"+name] = s
	return s, nil
}
func (f *fakeAPI) DeleteSnapshot(_ context.Context, rg, name string) error {
	if _, ok := f.snaps[rg+"/"+name]; !ok {
		return ErrNotFound
	}
	delete(f.snaps, rg+"/"+name)
	return nil
}

func mapsValues[K comparable, V any](m map[K]V) []V {
	var out []V
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestLocate(t *testing.T) {
	ctx := context.Background()
	p := NewWithAPI(Settings{SubscriptionID: "0000"}, newFake())
	for tg, want := range map[snapshot.Target]string{
		{VMID: sub + "rg2/providers/Microsoft.Compute/virtualMachines/db1"}: "db1",
		{VMName: "db1", ResourceGroup: "rg2"}:                               "db1",
		{VMName: "web1"}:                                                    "web1",
		{Hostname: "web1.corp.example.com", Address: "10.0.0.1"}:            "web1",
		{Hostname: "db1.other.example.com"}:                                 "db1",
	} {
		ref, err := p.Locate(ctx, tg)
		if err != nil || ref.Name != want {
			t.Errorf("locate %+v: %v %+v", tg, err, ref)
		}
	}
	if _, err := p.Locate(ctx, snapshot.Target{VMName: "nope", ResourceGroup: "rg1"}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Errorf("missing: %v", err)
	}
	if _, err := p.Locate(ctx, snapshot.Target{Address: "10.0.0.1"}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Errorf("ip-only should not match: %v", err)
	}
}

func TestSnapshotRevertDelete(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	p := NewWithAPI(Settings{SubscriptionID: "0000", DeleteReplacedDisks: true}, f)
	p.now = func() time.Time { return time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC) }

	ref, err := p.Locate(ctx, snapshot.Target{VMName: "web1", ResourceGroup: "rg1"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Snapshot(ctx, ref, strings.Repeat("n", 90), snapshot.Options{Tags: map[string]string{"patchwright:snapshot-id": "5"}})
	if err != nil || len(snap.Disks) != 2 || !snap.Disks[0].Root || *snap.Disks[1].Lun != 0 {
		t.Fatalf("snapshot: %v %+v", err, snap)
	}
	if s := f.snaps["rg1/"+strings.Repeat("n", 77)+"-os"]; s.Tags["patchwright-snapshot-id"] == nil {
		t.Fatal("tags not set / ':' not replaced")
	}

	f.calls = nil
	if err := p.Revert(ctx, snap); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if want := []string{"Deallocate", "CreateDisk", "CreateDisk", "UpdateVM", "Start"}; !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v want %v", f.calls, want)
	}
	vm := f.vms["rg1/web1"]
	sp := vm.Properties.StorageProfile
	if *sp.OSDisk.Name != "web1-os-pw1201080000" || *sp.DataDisks[0].Name != "web1-data0-pw1201080000" {
		t.Fatalf("disks not swapped: %s %s", *sp.OSDisk.Name, *sp.DataDisks[0].Name)
	}
	nd := f.disks["rg1/web1-os-pw1201080000"]
	if *nd.Zones[0] != "1" || *nd.SKU.Name != armcompute.DiskStorageAccountTypesPremiumLRS {
		t.Fatal("zone/sku not copied")
	}
	if _, ok := f.disks["rg1/web1-os"]; ok {
		t.Fatal("old disk kept despite delete_replaced_disks")
	}
	if f.power["rg1/web1"] != "running" {
		t.Fatal("vm not started")
	}

	if err := p.Delete(ctx, snap); err != nil || len(f.snaps) != 0 {
		t.Fatalf("delete: %v %d", err, len(f.snaps))
	}
	if err := p.Delete(ctx, snap); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(snapshot.ProviderConfig{Settings: []byte(`{}`)}, nil); err == nil {
		t.Fatal("subscription required")
	}
}
