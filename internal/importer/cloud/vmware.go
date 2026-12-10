package cloud

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snapvmware "github.com/wilminator/patchwright/internal/snapshot/vmware"
)

// VMwareSettings is a "vmware" import source's settings JSON.
//
//	{"include_powered_off": false,
//	 "address": "ip",     // ip (VMware Tools guest IP) | hostname (guest hostname)
//	 "name": "vm",        // vm (inventory name) | hostname (guest hostname)
//	 "tags": ["vsphere"]}
//
// Guest IP and hostname come from VMware Tools; VMs without Tools fall
// back to the inventory name as the address.
type VMwareSettings struct {
	IncludePoweredOff bool     `json:"include_powered_off,omitempty"`
	Address           string   `json:"address,omitempty"`
	Name              string   `json:"name,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// VMwareSource implements importer.Source for vSphere.
type VMwareSource struct {
	ProviderID int64
	Settings   VMwareSettings
	URL        *url.URL // includes credentials
	Insecure   bool
	Datacenter string
}

func buildVMware(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s VMwareSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var err error
	if s.Address, err = addressMode("vmware", s.Address, "ip", "hostname"); err != nil {
		return nil, err
	}
	if s.Name, err = addressMode("vmware", s.Name, "vm", "hostname"); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	var ps snapvmware.Settings
	if err := snapshot.DecodeSettings(pc.Settings, &ps); err != nil {
		return nil, err
	}
	var sec snapvmware.Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if ps.Endpoint == "" || sec.Username == "" {
		return nil, errors.New("vmware: provider needs an endpoint, username and password")
	}
	// Same URL rules as the snapshot provider: bare host means https and /sdk.
	ep := ps.Endpoint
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
	return &VMwareSource{ProviderID: pc.ID, Settings: s, URL: u, Insecure: ps.Insecure, Datacenter: ps.Datacenter}, nil
}

var vmwareProps = []string{"name", "config.instanceUuid", "config.template", "config.guestFullName",
	"guest.ipAddress", "guest.hostName", "guest.guestFullName", "guest.guestFamily", "guest.net", "runtime.powerState"}

// Enumerate logs in, reads every VM's properties in one round trip, and
// logs out.
func (v *VMwareSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	c, err := govmomi.NewClient(ctx, v.URL, v.Insecure)
	if err != nil {
		return nil, fmt.Errorf("vmware: connect %s: %w", v.URL.Host, err)
	}
	defer c.Logout(context.WithoutCancel(ctx))
	root := c.ServiceContent.RootFolder
	if v.Datacenter != "" {
		dc, err := find.NewFinder(c.Client).Datacenter(ctx, v.Datacenter)
		if err != nil {
			return nil, fmt.Errorf("vmware: datacenter %q: %w", v.Datacenter, err)
		}
		root = dc.Reference()
	}
	cv, err := view.NewManager(c.Client).CreateContainerView(ctx, root, []string{"VirtualMachine"}, true)
	if err != nil {
		return nil, err
	}
	defer cv.Destroy(context.WithoutCancel(ctx))
	var vms []mo.VirtualMachine
	if err := cv.Retrieve(ctx, []string{"VirtualMachine"}, vmwareProps, &vms); err != nil {
		return nil, err
	}
	var out []importer.Candidate
	for _, vm := range vms {
		if cand, ok := v.Map(vm); ok {
			out = append(out, cand)
		}
	}
	return importer.FinishCandidates(importer.KindVMware, out), nil
}

// Map turns one VM into a candidate; templates (and powered-off VMs unless
// asked) are skipped.
func (v *VMwareSource) Map(vm mo.VirtualMachine) (importer.Candidate, bool) {
	if vm.Config != nil && vm.Config.Template {
		return importer.Candidate{}, false
	}
	if !v.Settings.IncludePoweredOff && vm.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOn {
		return importer.Candidate{}, false
	}
	c := importer.Candidate{Name: vm.Name}
	uuid := ""
	osText := ""
	if vm.Config != nil {
		uuid = vm.Config.InstanceUuid
		osText = vm.Config.GuestFullName
	}
	var host, ip string
	if g := vm.Guest; g != nil {
		host = strings.ToLower(g.HostName)
		ip = g.IpAddress
		if ip == "" {
			var ips []string
			for _, n := range g.Net {
				ips = append(ips, n.IpAddress...)
			}
			ip = firstIPv4(ips)
		}
		if g.GuestFullName != "" {
			osText = g.GuestFullName
		}
		switch g.GuestFamily {
		case string(types.VirtualMachineGuestOsFamilyWindowsGuest):
			c.OSFamily = "windows"
		case string(types.VirtualMachineGuestOsFamilyLinuxGuest):
			c.OSFamily = "linux"
		}
	}
	if c.OSFamily == "" {
		c.OSFamily = osFromText(osText)
	}
	c.OSName = osText
	if v.Settings.Name == "hostname" && host != "" {
		c.Name = host
	}
	c.Address = ip
	if v.Settings.Address == "hostname" || c.Address == "" {
		c.Address = host
	}
	// The instance UUID survives vMotion and re-registration; the MoRef
	// does not survive re-registration, so it is only a fallback.
	c.SourceID = strings.ToLower(uuid)
	if c.SourceID == "" {
		c.SourceID = vm.Self.Value
	}
	c.Target = &importer.SnapshotTarget{ProviderID: v.ProviderID, VMID: vm.Self.Value, VMName: vm.Name, InstanceUUID: uuid}
	return finish(c, v.Settings.Tags, ""), true
}
