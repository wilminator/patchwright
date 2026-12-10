package vmware

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"testing"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/wilminator/patchwright/internal/snapshot"
)

// startVCSim runs an in-process vCenter simulator (2 hosts, several VMs)
// that only accepts admin/secret, and returns a provider pointed at it.
func startVCSim(t *testing.T) (*simulator.Model, *simulator.Server, snapshot.Provider) {
	t.Helper()
	m := simulator.VPX()
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	m.Service.Listen = &url.URL{User: url.UserPassword("admin", "secret")}
	s := m.Service.NewServer()
	t.Cleanup(func() { s.Close(); m.Remove() })
	settings, _ := json.Marshal(Settings{Endpoint: endpoint(s), Insecure: true})
	p, err := snapshot.New(snapshot.ProviderConfig{Kind: snapshot.KindVMware, Settings: settings}, []byte(`{"username":"admin","password":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	return m, s, p
}

// endpoint is the simulator URL without credentials (vcsim speaks plain
// HTTP; real vCenters get "https://" added by New).
func endpoint(s *simulator.Server) string {
	u := *s.URL
	u.User = nil
	return u.String()
}

// client logs in directly so tests can arrange and inspect VM state.
func client(t *testing.T, s *simulator.Server) *govmomi.Client {
	u := *s.URL
	u.User = url.UserPassword("admin", "secret")
	c, err := govmomi.NewClient(context.Background(), &u, true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// setGuest uses vcsim's "SET.<property>" ExtraConfig hook to fake what
// VMware Tools would report.
func setGuest(t *testing.T, vm *object.VirtualMachine, ip, host string) {
	ctx := context.Background()
	task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{ExtraConfig: []types.BaseOptionValue{
		&types.OptionValue{Key: "SET.guest.ipAddress", Value: ip},
		&types.OptionValue{Key: "SET.guest.hostName", Value: host},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}

func vmByName(t *testing.T, c *govmomi.Client, name string) *object.VirtualMachine {
	f := find.NewFinder(c.Client, true)
	dc, err := f.DefaultDatacenter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.SetDatacenter(dc)
	vm, err := f.VirtualMachine(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	_, s, p := startVCSim(t)
	c := client(t, s)
	vm := vmByName(t, c, "DC0_H0_VM0")
	setGuest(t, vm, "10.1.2.3", "web1.corp.example.com")
	other := vmByName(t, c, "DC0_H0_VM1")

	if err := p.Test(ctx); err != nil {
		t.Fatalf("test: %v", err)
	}

	// Locate by IP, by guest hostname (short form), by inventory name,
	// and by explicit MoRef.
	for _, tg := range []snapshot.Target{
		{Address: "10.1.2.3"},
		{Hostname: "web1", Address: "web1"},
		{Hostname: "DC0_H0_VM0"},
		{VMID: vm.Reference().Value},
	} {
		ref, err := p.Locate(ctx, tg)
		if err != nil || ref.ID != vm.Reference().Value {
			t.Fatalf("locate %+v: %v %+v", tg, err, ref)
		}
	}
	if ref, err := p.Locate(ctx, snapshot.Target{VMName: "DC0_H0_VM1"}); err != nil || ref.ID != other.Reference().Value {
		t.Fatalf("locate by name: %v", err)
	}
	if _, err := p.Locate(ctx, snapshot.Target{Address: "10.9.9.9", Hostname: "nope"}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Fatalf("missing: %v", err)
	}

	ref, _ := p.Locate(ctx, snapshot.Target{Address: "10.1.2.3"})
	snap, err := p.Snapshot(ctx, ref, "pw-1-web1", snapshot.Options{Description: "test"})
	if err != nil || snap.ID == "" || snap.Extra["power_state"] != "poweredOn" {
		t.Fatalf("snapshot: %v %+v", err, snap)
	}

	// The ref must survive a JSON round trip (it is stored in Postgres).
	b, _ := json.Marshal(snap)
	var stored snapshot.SnapshotRef
	_ = json.Unmarshal(b, &stored)

	// Power off to simulate a broken patch; revert must power it back on.
	task, _ := vm.PowerOff(ctx)
	_ = task.Wait(ctx)
	if err := p.Revert(ctx, stored); err != nil {
		t.Fatalf("revert: %v", err)
	}
	var mvm mo.VirtualMachine
	_ = vm.Properties(ctx, vm.Reference(), []string{"runtime.powerState", "snapshot"}, &mvm)
	if mvm.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOn {
		t.Fatalf("power state after revert: %s", mvm.Runtime.PowerState)
	}
	if mvm.Snapshot == nil || len(mvm.Snapshot.RootSnapshotList) != 1 {
		t.Fatal("snapshot missing after revert")
	}

	if err := p.Delete(ctx, stored); err != nil {
		t.Fatalf("delete: %v", err)
	}
	mvm = mo.VirtualMachine{}
	_ = vm.Properties(ctx, vm.Reference(), []string{"snapshot"}, &mvm)
	if mvm.Snapshot != nil && len(mvm.Snapshot.RootSnapshotList) != 0 {
		t.Fatal("snapshot still present")
	}
	if err := p.Delete(ctx, stored); err != nil {
		t.Fatalf("second delete should be a no-op: %v", err)
	}
}

func TestAmbiguous(t *testing.T) {
	ctx := context.Background()
	_, s, p := startVCSim(t)
	c := client(t, s)
	setGuest(t, vmByName(t, c, "DC0_H0_VM0"), "10.0.0.7", "a")
	setGuest(t, vmByName(t, c, "DC0_H0_VM1"), "10.0.0.7", "b")
	if _, err := p.Locate(ctx, snapshot.Target{Address: "10.0.0.7"}); !errors.Is(err, snapshot.ErrAmbiguous) {
		t.Fatalf("want ambiguous, got %v", err)
	}
}

func TestBadCredentials(t *testing.T) {
	_, s, _ := startVCSim(t)
	settings, _ := json.Marshal(Settings{Endpoint: endpoint(s), Insecure: true})
	p, err := New(snapshot.ProviderConfig{Kind: snapshot.KindVMware, Settings: settings}, []byte(`{"username":"admin","password":"wrong"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Test(context.Background()); err == nil {
		t.Fatal("want login error")
	}
	if _, err := New(snapshot.ProviderConfig{Settings: []byte(`{}`)}, nil); err == nil {
		t.Fatal("want validation error")
	}
}
