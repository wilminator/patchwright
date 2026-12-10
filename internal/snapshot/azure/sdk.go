package azure

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
)

// sdkAPI implements API with the real armcompute clients. Every Begin*
// call is followed by PollUntilDone so callers see a finished operation.
type sdkAPI struct {
	vms   *armcompute.VirtualMachinesClient
	disks *armcompute.DisksClient
	snaps *armcompute.SnapshotsClient
}

func newSDKAPI(subscription string, sec Secret) (*sdkAPI, error) {
	var cred azcore.TokenCredential
	var err error
	if sec.ClientID != "" {
		cred, err = azidentity.NewClientSecretCredential(sec.TenantID, sec.ClientID, sec.ClientSecret, nil)
	} else {
		cred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("azure: credential: %w", err)
	}
	f, err := armcompute.NewClientFactory(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azure: client: %w", err)
	}
	return &sdkAPI{vms: f.NewVirtualMachinesClient(), disks: f.NewDisksClient(), snaps: f.NewSnapshotsClient()}, nil
}

func (a *sdkAPI) GetVM(ctx context.Context, rg, name string) (armcompute.VirtualMachine, error) {
	r, err := a.vms.Get(ctx, rg, name, nil)
	return r.VirtualMachine, mapNotFound(err)
}

func (a *sdkAPI) ListVMs(ctx context.Context) ([]armcompute.VirtualMachine, error) {
	var out []armcompute.VirtualMachine
	pager := a.vms.NewListAllPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, vm := range page.Value {
			if vm != nil {
				out = append(out, *vm)
			}
		}
	}
	return out, nil
}

func (a *sdkAPI) UpdateVM(ctx context.Context, rg, name string, vm armcompute.VirtualMachine) error {
	p, err := a.vms.BeginCreateOrUpdate(ctx, rg, name, vm, nil)
	if err != nil {
		return err
	}
	_, err = p.PollUntilDone(ctx, nil)
	return err
}

func (a *sdkAPI) Deallocate(ctx context.Context, rg, name string) error {
	p, err := a.vms.BeginDeallocate(ctx, rg, name, nil)
	if err != nil {
		return err
	}
	_, err = p.PollUntilDone(ctx, nil)
	return err
}

func (a *sdkAPI) Start(ctx context.Context, rg, name string) error {
	p, err := a.vms.BeginStart(ctx, rg, name, nil)
	if err != nil {
		return err
	}
	_, err = p.PollUntilDone(ctx, nil)
	return err
}

func (a *sdkAPI) GetDisk(ctx context.Context, rg, name string) (armcompute.Disk, error) {
	r, err := a.disks.Get(ctx, rg, name, nil)
	return r.Disk, mapNotFound(err)
}

func (a *sdkAPI) CreateDisk(ctx context.Context, rg, name string, d armcompute.Disk) (armcompute.Disk, error) {
	p, err := a.disks.BeginCreateOrUpdate(ctx, rg, name, d, nil)
	if err != nil {
		return armcompute.Disk{}, err
	}
	r, err := p.PollUntilDone(ctx, nil)
	return r.Disk, err
}

func (a *sdkAPI) DeleteDisk(ctx context.Context, rg, name string) error {
	p, err := a.disks.BeginDelete(ctx, rg, name, nil)
	if err != nil {
		return mapNotFound(err)
	}
	_, err = p.PollUntilDone(ctx, nil)
	return mapNotFound(err)
}

func (a *sdkAPI) CreateSnapshot(ctx context.Context, rg, name string, s armcompute.Snapshot) (armcompute.Snapshot, error) {
	p, err := a.snaps.BeginCreateOrUpdate(ctx, rg, name, s, nil)
	if err != nil {
		return armcompute.Snapshot{}, err
	}
	r, err := p.PollUntilDone(ctx, nil)
	return r.Snapshot, err
}

func (a *sdkAPI) DeleteSnapshot(ctx context.Context, rg, name string) error {
	p, err := a.snaps.BeginDelete(ctx, rg, name, nil)
	if err != nil {
		return mapNotFound(err)
	}
	_, err = p.PollUntilDone(ctx, nil)
	return mapNotFound(err)
}
