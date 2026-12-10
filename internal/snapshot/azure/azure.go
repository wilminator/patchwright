// Package azure snapshots Azure VMs with managed-disk snapshots
// (azure-sdk-for-go armcompute).
//
// Snapshot: one incremental snapshot per managed disk (OS + every data
// disk). Note Azure snapshots disks one by one, so a multi-disk VM is
// crash-consistent per disk, not across disks; applications that spread
// one database over several disks should be quiesced first (or a future
// version can use VM restore points).
//
// Revert (Azure has no in-place "revert disk"):
//
//  1. Deallocate the VM (a running VM's OS disk cannot be swapped).
//  2. For each disk, create a new managed disk from its snapshot with the
//     original disk's SKU, zone and location, named "<old>-pw<time>".
//  3. Update the VM: point the OS disk and each data disk (matched by
//     LUN) at the new disks.
//  4. Start the VM.
//
// The replaced disks are kept (or deleted with delete_replaced_disks).
// Expect 5-15 minutes, mostly deallocate/start.
//
// Locate supports an explicit resource id, VM name + resource group, or a
// VM name / computer name equal to the server's hostname. Matching on IP
// would need the network API (armnetwork) and is not implemented: set
// vm_name or vm_id on the server's snapshot target instead.
//
// Settings JSON:
//
//	{"subscription_id": "0000-...",
//	 "snapshot_resource_group": "",   // default: the VM's resource group
//	 "delete_replaced_disks": false}
//
// Secret JSON (optional): {"tenant_id": "...", "client_id": "...",
// "client_secret": "..."} for a service principal. Leave empty to use
// DefaultAzureCredential (managed identity, workload identity, env).
//
// RBAC: "Virtual Machine Contributor" + "Disk Snapshot Contributor" (or
// Contributor) on the resource groups involved.
package azure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func init() { snapshot.Register(snapshot.KindAzure, New) }

// Settings is the provider's settings JSON.
type Settings struct {
	SubscriptionID        string `json:"subscription_id"`
	SnapshotResourceGroup string `json:"snapshot_resource_group,omitempty"`
	DeleteReplacedDisks   bool   `json:"delete_replaced_disks,omitempty"`
}

// Secret is the provider's optional secret JSON.
type Secret struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// API is the small set of Azure operations this provider needs, each one
// already waiting for its long-running operation. Our own interface (not
// the SDK clients) keeps tests free of HTTP fakes and pollers.
type API interface {
	GetVM(ctx context.Context, rg, name string) (armcompute.VirtualMachine, error)
	ListVMs(ctx context.Context) ([]armcompute.VirtualMachine, error)
	UpdateVM(ctx context.Context, rg, name string, vm armcompute.VirtualMachine) error
	Deallocate(ctx context.Context, rg, name string) error
	Start(ctx context.Context, rg, name string) error
	GetDisk(ctx context.Context, rg, name string) (armcompute.Disk, error)
	CreateDisk(ctx context.Context, rg, name string, d armcompute.Disk) (armcompute.Disk, error)
	DeleteDisk(ctx context.Context, rg, name string) error
	CreateSnapshot(ctx context.Context, rg, name string, s armcompute.Snapshot) (armcompute.Snapshot, error)
	DeleteSnapshot(ctx context.Context, rg, name string) error
}

// ErrNotFound is returned by API implementations for a missing resource.
var ErrNotFound = errors.New("azure resource not found")

// Provider implements snapshot.Provider for Azure.
type Provider struct {
	settings Settings
	api      API
	now      func() time.Time
}

// New validates the config and returns a Provider backed by the SDK.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var sec Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if s.SubscriptionID == "" {
		return nil, errors.New("azure: settings.subscription_id is required")
	}
	api, err := newSDKAPI(s.SubscriptionID, sec)
	if err != nil {
		return nil, err
	}
	return NewWithAPI(s, api), nil
}

// NewWithAPI builds a Provider on any API implementation (tests).
func NewWithAPI(s Settings, api API) *Provider {
	return &Provider{settings: s, api: api, now: time.Now}
}

func (p *Provider) Kind() string { return snapshot.KindAzure }

// Test lists VMs, which proves the credential and subscription access.
func (p *Provider) Test(ctx context.Context) error {
	_, err := p.api.ListVMs(ctx)
	return err
}

func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	switch {
	case t.VMID != "":
		id, err := arm.ParseResourceID(t.VMID)
		if err != nil {
			return snapshot.VMRef{}, fmt.Errorf("azure: vm_id: %w", err)
		}
		return p.get(ctx, id.ResourceGroupName, id.Name)
	case t.VMName != "" && t.ResourceGroup != "":
		return p.get(ctx, t.ResourceGroup, t.VMName)
	}
	vms, err := p.api.ListVMs(ctx)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var match []armcompute.VirtualMachine
	for _, vm := range vms {
		name := str(vm.Name)
		computer := ""
		if vm.Properties != nil && vm.Properties.OSProfile != nil {
			computer = str(vm.Properties.OSProfile.ComputerName)
		}
		if t.VMName != "" {
			if strings.EqualFold(name, t.VMName) {
				match = append(match, vm)
			}
		} else if sameHost(name, t.Hostname) || sameHost(name, t.Address) || sameHost(computer, t.Hostname) || sameHost(computer, t.Address) {
			match = append(match, vm)
		}
	}
	switch len(match) {
	case 0:
		return snapshot.VMRef{}, fmt.Errorf("azure: %w for server %q (%s); set vm_name/vm_id on the target", snapshot.ErrVMNotFound, t.Hostname, t.Address)
	case 1:
		return ref(match[0]), nil
	}
	ids := make([]string, len(match))
	for i, m := range match {
		ids[i] = str(m.ID)
	}
	return snapshot.VMRef{}, fmt.Errorf("azure: %w: %s", snapshot.ErrAmbiguous, strings.Join(ids, ", "))
}

func sameHost(candidate, host string) bool {
	if candidate == "" || host == "" || net.ParseIP(host) != nil {
		return false
	}
	a, b := strings.ToLower(candidate), strings.ToLower(host)
	short := func(s string) string { return strings.SplitN(s, ".", 2)[0] }
	return a == b || short(a) == short(b) && (a == short(a) || b == short(b))
}

func (p *Provider) get(ctx context.Context, rg, name string) (snapshot.VMRef, error) {
	vm, err := p.api.GetVM(ctx, rg, name)
	if errors.Is(err, ErrNotFound) {
		return snapshot.VMRef{}, fmt.Errorf("azure: %w: %s/%s", snapshot.ErrVMNotFound, rg, name)
	}
	if err != nil {
		return snapshot.VMRef{}, err
	}
	return ref(vm), nil
}

func ref(vm armcompute.VirtualMachine) snapshot.VMRef {
	r := snapshot.VMRef{Kind: snapshot.KindAzure, ID: str(vm.ID), Name: str(vm.Name), Region: str(vm.Location)}
	if id, err := arm.ParseResourceID(r.ID); err == nil {
		r.Extra = map[string]string{"resource_group": id.ResourceGroupName}
	}
	return r
}

// vmDisk is one managed disk attached to the VM.
type vmDisk struct {
	id  string
	lun *int32 // nil = OS disk
}

func disksOf(vm armcompute.VirtualMachine) ([]vmDisk, error) {
	if vm.Properties == nil || vm.Properties.StorageProfile == nil || vm.Properties.StorageProfile.OSDisk == nil ||
		vm.Properties.StorageProfile.OSDisk.ManagedDisk == nil {
		return nil, errors.New("azure: vm has no managed OS disk (unmanaged VHD disks are not supported)")
	}
	sp := vm.Properties.StorageProfile
	out := []vmDisk{{id: str(sp.OSDisk.ManagedDisk.ID)}}
	for _, d := range sp.DataDisks {
		if d.ManagedDisk == nil || d.ManagedDisk.ID == nil {
			continue
		}
		out = append(out, vmDisk{id: *d.ManagedDisk.ID, lun: d.Lun})
	}
	return out, nil
}

func vmIDParts(ref snapshot.VMRef) (rg, name string, err error) {
	id, err := arm.ParseResourceID(ref.ID)
	if err != nil {
		return "", "", fmt.Errorf("azure: vm id: %w", err)
	}
	return id.ResourceGroupName, id.Name, nil
}

// resourceName trims to Azure's 80-character limit for disks/snapshots.
func resourceName(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.TrimRight(s, ".-")
}

// Snapshot takes an incremental snapshot of every managed disk. If one
// fails, the ones already taken are returned in the ref so the caller can
// record and later delete them.
func (p *Provider) Snapshot(ctx context.Context, ref snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: snapshot.KindAzure, VM: ref, Name: name}
	rg, vmName, err := vmIDParts(ref)
	if err != nil {
		return out, err
	}
	vm, err := p.api.GetVM(ctx, rg, vmName)
	if err != nil {
		return out, err
	}
	disks, err := disksOf(vm)
	if err != nil {
		return out, err
	}
	snapRG := p.settings.SnapshotResourceGroup
	if snapRG == "" {
		snapRG = rg
	}
	tags := map[string]*string{"patchwright-managed": to.Ptr("true")}
	for k, v := range opts.Tags {
		tags[strings.ReplaceAll(k, ":", "-")] = to.Ptr(v)
	}
	for _, d := range disks {
		suffix := "-os"
		if d.lun != nil {
			suffix = fmt.Sprintf("-lun%d", *d.lun)
		}
		sname := resourceName(name[:min(len(name), 80-len(suffix))] + suffix)
		snap, err := p.api.CreateSnapshot(ctx, snapRG, sname, armcompute.Snapshot{
			Location: vm.Location,
			Tags:     tags,
			Properties: &armcompute.SnapshotProperties{
				CreationData: &armcompute.CreationData{CreateOption: to.Ptr(armcompute.DiskCreateOptionCopy), SourceResourceID: to.Ptr(d.id)},
				Incremental:  to.Ptr(true),
			},
		})
		if err != nil {
			return out, fmt.Errorf("azure: snapshot disk %s: %w", d.id, err)
		}
		ds := snapshot.DiskSnapshot{DiskID: d.id, SnapshotID: str(snap.ID), Lun: d.lun, Root: d.lun == nil}
		if ds.Root {
			out.ID = ds.SnapshotID
		}
		out.Disks = append(out.Disks, ds)
	}
	out.CreatedAt = p.now().UTC()
	return out, nil
}

// Revert follows the procedure in the package comment.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	rg, vmName, err := vmIDParts(s.VM)
	if err != nil {
		return err
	}
	if err := p.api.Deallocate(ctx, rg, vmName); err != nil {
		return fmt.Errorf("azure: deallocate: %w", err)
	}
	vm, err := p.api.GetVM(ctx, rg, vmName)
	if err != nil {
		return err
	}
	if vm.Properties == nil || vm.Properties.StorageProfile == nil || vm.Properties.StorageProfile.OSDisk == nil {
		return errors.New("azure: vm has no storage profile")
	}
	sp := vm.Properties.StorageProfile
	stamp := p.now().UTC().Format("0102150405")
	var replaced []string
	for _, d := range s.Disks {
		old, err := arm.ParseResourceID(d.DiskID)
		if err != nil {
			return fmt.Errorf("azure: disk id: %w", err)
		}
		orig, err := p.api.GetDisk(ctx, old.ResourceGroupName, old.Name)
		if err != nil {
			return fmt.Errorf("azure: read original disk %s: %w", old.Name, err)
		}
		newName := resourceName(old.Name[:min(len(old.Name), 64)] + "-pw" + stamp)
		nd, err := p.api.CreateDisk(ctx, old.ResourceGroupName, newName, armcompute.Disk{
			Location: orig.Location,
			SKU:      orig.SKU,
			Zones:    orig.Zones,
			Tags:     map[string]*string{"patchwright-restored-from": to.Ptr(d.SnapshotID)},
			Properties: &armcompute.DiskProperties{
				CreationData: &armcompute.CreationData{CreateOption: to.Ptr(armcompute.DiskCreateOptionCopy), SourceResourceID: to.Ptr(d.SnapshotID)},
			},
		})
		if err != nil {
			return fmt.Errorf("azure: create disk from %s: %w", d.SnapshotID, err)
		}
		if !swapDisk(sp, d, str(nd.ID), newName) {
			return fmt.Errorf("azure: disk %s (lun %v) is no longer attached to the vm", old.Name, d.Lun)
		}
		replaced = append(replaced, d.DiskID)
	}
	vm.Resources = nil // extensions are read-only here; sending them back can fail the update
	if err := p.api.UpdateVM(ctx, rg, vmName, vm); err != nil {
		return fmt.Errorf("azure: attach restored disks: %w", err)
	}
	if err := p.api.Start(ctx, rg, vmName); err != nil {
		return fmt.Errorf("azure: start: %w", err)
	}
	if p.settings.DeleteReplacedDisks {
		for _, id := range replaced {
			if rid, err := arm.ParseResourceID(id); err == nil {
				if err := p.api.DeleteDisk(ctx, rid.ResourceGroupName, rid.Name); err != nil && !errors.Is(err, ErrNotFound) {
					return fmt.Errorf("azure: delete replaced disk %s: %w", rid.Name, err)
				}
			}
		}
	}
	return nil
}

func swapDisk(sp *armcompute.StorageProfile, d snapshot.DiskSnapshot, newID, newName string) bool {
	if d.Lun == nil {
		sp.OSDisk.ManagedDisk.ID, sp.OSDisk.Name = to.Ptr(newID), to.Ptr(newName)
		return true
	}
	for _, dd := range sp.DataDisks {
		if dd.Lun != nil && *dd.Lun == *d.Lun {
			if dd.ManagedDisk == nil {
				dd.ManagedDisk = &armcompute.ManagedDiskParameters{}
			}
			dd.ManagedDisk.ID, dd.Name = to.Ptr(newID), to.Ptr(newName)
			return true
		}
	}
	return false
}

// Delete deletes each disk snapshot; already-deleted ones are skipped.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	var errs []error
	for _, d := range s.Disks {
		id, err := arm.ParseResourceID(d.SnapshotID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := p.api.DeleteSnapshot(ctx, id.ResourceGroupName, id.Name); err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, fmt.Errorf("azure: delete snapshot %s: %w", id.Name, err))
		}
	}
	return errors.Join(errs...)
}

// mapNotFound maps a 404 from the SDK to ErrNotFound.
func mapNotFound(err error) error {
	var re *azcore.ResponseError
	if errors.As(err, &re) && re.StatusCode == 404 {
		return errors.Join(ErrNotFound, err)
	}
	return err
}

// str dereferences an SDK string pointer ("" for nil).
func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
