// Package vmware snapshots VMs on VMware vSphere (vCenter or a standalone
// ESXi host) with govmomi.
//
// Snapshots are disk-only (no memory): before patching we only need the
// disks back, and a memory snapshot of a large VM takes minutes and
// gigabytes. Reverting to a disk-only snapshot leaves the VM powered off,
// so Revert powers it back on when it was running at snapshot time.
//
// Settings JSON:
//
//	{"endpoint": "vcenter.example.com" | "https://vc/sdk",
//	 "datacenter": "DC1",   // optional: limit Locate to one datacenter
//	 "insecure": false,     // skip TLS verification (lab only)
//	 "quiesce": false}      // VMware Tools quiesce before the snapshot
//
// Secret JSON: {"username": "svc-patchwright@vsphere.local", "password": "..."}
//
// Minimum vCenter privileges: VirtualMachine.State.CreateSnapshot,
// RevertToSnapshot, RemoveSnapshot, VirtualMachine.Interact.PowerOn, and
// read access on the inventory.
package vmware

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func init() { snapshot.Register(snapshot.KindVMware, New) }

// Settings is the provider's settings JSON.
type Settings struct {
	Endpoint   string `json:"endpoint"`
	Datacenter string `json:"datacenter,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	Quiesce    bool   `json:"quiesce,omitempty"`
}

// Secret is the provider's secret JSON.
type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Provider implements snapshot.Provider for vSphere.
type Provider struct {
	url      *url.URL
	settings Settings
}

// New validates the config and returns a Provider. It does not connect;
// each operation logs in and out so no vCenter session is left open
// between patch windows.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var sec Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if s.Endpoint == "" {
		return nil, errors.New("vmware: settings.endpoint is required")
	}
	if sec.Username == "" || sec.Password == "" {
		return nil, errors.New("vmware: secret needs username and password")
	}
	ep := s.Endpoint
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, fmt.Errorf("vmware: endpoint: %w", err)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/sdk"
	}
	u.User = url.UserPassword(sec.Username, sec.Password)
	return &Provider{url: u, settings: s}, nil
}

func (p *Provider) Kind() string { return snapshot.KindVMware }

// connect logs in, runs fn, and logs out.
func (p *Provider) connect(ctx context.Context, fn func(c *govmomi.Client) error) error {
	c, err := govmomi.NewClient(ctx, p.url, p.settings.Insecure)
	if err != nil {
		return fmt.Errorf("vmware: connect %s: %w", p.url.Host, err)
	}
	defer c.Logout(context.WithoutCancel(ctx))
	return fn(c)
}

// Test logs in; NewClient fails on bad credentials or TLS problems.
func (p *Provider) Test(ctx context.Context) error {
	return p.connect(ctx, func(*govmomi.Client) error { return nil })
}

// vmProps are the properties Locate reads for every VM in one round trip.
var vmProps = []string{"name", "config.instanceUuid", "guest.ipAddress", "guest.hostName", "guest.net", "runtime.powerState"}

// Locate finds the VM. Order: explicit MoRef, explicit instance UUID,
// explicit inventory name; otherwise match the server's address against
// guest IPs (needs VMware Tools), then its hostname against the guest
// hostname, then against the VM's inventory name.
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	var ref snapshot.VMRef
	err := p.connect(ctx, func(c *govmomi.Client) error {
		vms, err := p.listVMs(ctx, c)
		if err != nil {
			return err
		}
		var match []mo.VirtualMachine
		switch {
		case t.VMID != "":
			match = filter(vms, func(vm mo.VirtualMachine) bool { return vm.Self.Value == t.VMID })
		case t.InstanceUUID != "":
			match = filter(vms, func(vm mo.VirtualMachine) bool {
				return vm.Config != nil && strings.EqualFold(vm.Config.InstanceUuid, t.InstanceUUID)
			})
		case t.VMName != "":
			match = filter(vms, func(vm mo.VirtualMachine) bool { return vm.Name == t.VMName })
		default:
			match = guess(vms, t)
		}
		switch len(match) {
		case 0:
			return fmt.Errorf("vmware: %w for server %q (%s)", snapshot.ErrVMNotFound, t.Hostname, t.Address)
		case 1:
			ref = toRef(match[0])
			return nil
		default:
			names := make([]string, len(match))
			for i, m := range match {
				names[i] = m.Name + " (" + m.Self.Value + ")"
			}
			return fmt.Errorf("vmware: %w: %s", snapshot.ErrAmbiguous, strings.Join(names, ", "))
		}
	})
	return ref, err
}

func guess(vms []mo.VirtualMachine, t snapshot.Target) []mo.VirtualMachine {
	if ip := net.ParseIP(t.Address); ip != nil {
		if m := filter(vms, func(vm mo.VirtualMachine) bool { return hasIP(vm, ip) }); len(m) > 0 {
			return m
		}
	}
	names := hostNames(t)
	if m := filter(vms, func(vm mo.VirtualMachine) bool {
		return vm.Guest != nil && vm.Guest.HostName != "" && matchesHost(vm.Guest.HostName, names)
	}); len(m) > 0 {
		return m
	}
	return filter(vms, func(vm mo.VirtualMachine) bool { return matchesHost(vm.Name, names) })
}

// hostNames returns the lower-cased names a server is known by, plus their
// short (first label) forms, so "web1" matches a guest reporting
// "web1.corp.example.com".
func hostNames(t snapshot.Target) []string {
	var out []string
	for _, n := range []string{t.Hostname, t.Address} {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" || net.ParseIP(n) != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

func matchesHost(candidate string, names []string) bool {
	c := strings.ToLower(candidate)
	for _, n := range names {
		if c == n || short(c) == short(n) && (c == short(c) || n == short(n)) {
			return true
		}
	}
	return false
}

func short(s string) string {
	if i := strings.IndexByte(s, '.'); i > 0 {
		return s[:i]
	}
	return s
}

func hasIP(vm mo.VirtualMachine, ip net.IP) bool {
	if vm.Guest == nil {
		return false
	}
	if g := net.ParseIP(vm.Guest.IpAddress); g != nil && g.Equal(ip) {
		return true
	}
	for _, n := range vm.Guest.Net {
		for _, a := range n.IpAddress {
			if g := net.ParseIP(a); g != nil && g.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func filter(vms []mo.VirtualMachine, keep func(mo.VirtualMachine) bool) []mo.VirtualMachine {
	var out []mo.VirtualMachine
	for _, vm := range vms {
		if keep(vm) {
			out = append(out, vm)
		}
	}
	return out
}

func toRef(vm mo.VirtualMachine) snapshot.VMRef {
	r := snapshot.VMRef{Kind: snapshot.KindVMware, ID: vm.Self.Value, Name: vm.Name, Extra: map[string]string{}}
	if vm.Config != nil {
		r.Extra["instance_uuid"] = vm.Config.InstanceUuid
	}
	return r
}

// listVMs reads every VM under the root folder (or the configured
// datacenter) with a container view: one property-collector call instead
// of one per VM.
func (p *Provider) listVMs(ctx context.Context, c *govmomi.Client) ([]mo.VirtualMachine, error) {
	root := c.ServiceContent.RootFolder
	if p.settings.Datacenter != "" {
		dc, err := find.NewFinder(c.Client).Datacenter(ctx, p.settings.Datacenter)
		if err != nil {
			return nil, fmt.Errorf("vmware: datacenter %q: %w", p.settings.Datacenter, err)
		}
		root = dc.Reference()
	}
	m := view.NewManager(c.Client)
	v, err := m.CreateContainerView(ctx, root, []string{"VirtualMachine"}, true)
	if err != nil {
		return nil, err
	}
	defer v.Destroy(context.WithoutCancel(ctx))
	var vms []mo.VirtualMachine
	if err := v.Retrieve(ctx, []string{"VirtualMachine"}, vmProps, &vms); err != nil {
		return nil, err
	}
	return vms, nil
}

func (p *Provider) vm(c *govmomi.Client, ref snapshot.VMRef) *object.VirtualMachine {
	return object.NewVirtualMachine(c.Client, types.ManagedObjectReference{Type: "VirtualMachine", Value: ref.ID})
}

func powerState(ctx context.Context, vm *object.VirtualMachine) (types.VirtualMachinePowerState, error) {
	var m mo.VirtualMachine
	if err := property.DefaultCollector(vm.Client()).RetrieveOne(ctx, vm.Reference(), []string{"runtime.powerState"}, &m); err != nil {
		return "", err
	}
	return m.Runtime.PowerState, nil
}

// Snapshot creates a disk-only snapshot and waits for the task. The
// power state is recorded so Revert knows whether to power the VM on.
func (p *Provider) Snapshot(ctx context.Context, ref snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: snapshot.KindVMware, VM: ref, Name: name, Extra: map[string]string{}}
	err := p.connect(ctx, func(c *govmomi.Client) error {
		vm := p.vm(c, ref)
		ps, err := powerState(ctx, vm)
		if err != nil {
			return fmt.Errorf("vmware: read vm %s: %w", ref.ID, err)
		}
		out.Extra["power_state"] = string(ps)
		task, err := vm.CreateSnapshot(ctx, name, opts.Description, false, opts.Quiesce || p.settings.Quiesce)
		if err != nil {
			return err
		}
		info, err := task.WaitForResult(ctx)
		if err != nil {
			return fmt.Errorf("vmware: create snapshot: %w", err)
		}
		snapRef, ok := info.Result.(types.ManagedObjectReference)
		if !ok {
			return fmt.Errorf("vmware: create snapshot returned %T", info.Result)
		}
		out.ID = snapRef.Value
		out.CreatedAt = time.Now().UTC()
		return nil
	})
	return out, err
}

// Revert reverts to the snapshot and powers the VM on if it was on when
// the snapshot was taken (a disk-only snapshot reverts to powered off).
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	return p.connect(ctx, func(c *govmomi.Client) error {
		vm := p.vm(c, s.VM)
		task, err := vm.RevertToSnapshot(ctx, s.ID, true)
		if err != nil {
			return fmt.Errorf("vmware: revert: %w", err)
		}
		if err := task.Wait(ctx); err != nil {
			return fmt.Errorf("vmware: revert: %w", err)
		}
		if s.Extra["power_state"] != string(types.VirtualMachinePowerStatePoweredOn) {
			return nil
		}
		ps, err := powerState(ctx, vm)
		if err != nil || ps == types.VirtualMachinePowerStatePoweredOn {
			return err
		}
		task, err = vm.PowerOn(ctx)
		if err == nil {
			err = task.Wait(ctx)
		}
		if err != nil {
			return fmt.Errorf("vmware: power on after revert: %w", err)
		}
		return nil
	})
}

// Delete removes the snapshot (children kept, disks consolidated). A
// snapshot that no longer exists counts as deleted.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	return p.connect(ctx, func(c *govmomi.Client) error {
		vm := p.vm(c, s.VM)
		consolidate := true
		task, err := vm.RemoveSnapshot(ctx, s.ID, false, &consolidate)
		if err != nil {
			if isNotFound(err) {
				return nil
			}
			return fmt.Errorf("vmware: remove snapshot: %w", err)
		}
		if err := task.Wait(ctx); err != nil && !isNotFound(err) {
			return fmt.Errorf("vmware: remove snapshot: %w", err)
		}
		return nil
	})
}

// isNotFound recognises "snapshot (or VM) is already gone" errors.
func isNotFound(err error) bool {
	var nf *find.NotFoundError
	if errors.As(err, &nf) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "managedobjectnotfound") || strings.Contains(msg, "no snapshots")
}
