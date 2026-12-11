package cloud

import (
	"context"
	"net"
	"strings"

	"github.com/wilminator/patchwright/internal/importer"
	snaphyperv "github.com/wilminator/patchwright/internal/snapshot/hyperv"
)

// HyperVSettings is a "hyperv" import source's settings JSON.
//
//	{"include_powered_off": false,
//	 "address": "ip",     // ip (guest IP) | hostname (guest FQDN)
//	 "name": "vm",        // vm (Hyper-V VM name) | hostname (guest FQDN)
//	 "tags": ["hyperv"]}
//
// Guest IPs, FQDN and OS name come from the Hyper-V integration services
// in the guest (KVP data exchange). A VM without them is imported by its
// VM name, used as the address too, which the admin can correct.
type HyperVSettings struct {
	IncludePoweredOff bool     `json:"include_powered_off,omitempty"`
	Address           string   `json:"address,omitempty"`
	Name              string   `json:"name,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// VMLister is the part of the Hyper-V snapshot provider the source needs
// (an interface so tests can substitute a fake host).
type VMLister interface {
	ListVMs(ctx context.Context) ([]snaphyperv.VM, error)
}

// HyperVSource implements importer.Source for one Hyper-V host. It
// borrows a "hyperv" snapshot provider, which knows how to reach the host
// (a managed server's transport, or direct WinRM), and runs the same VM
// listing script that the provider's Locate uses.
type HyperVSource struct {
	ProviderID int64
	Settings   HyperVSettings
	Host       VMLister
}

func buildHyperV(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s HyperVSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var err error
	if s.Address, err = addressMode(snaphyperv.Kind, s.Address, "ip", "hostname"); err != nil {
		return nil, err
	}
	if s.Name, err = addressMode(snaphyperv.Kind, s.Name, "vm", "hostname"); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	// Open validates the settings and does not connect, as a Builder must.
	p, err := snaphyperv.Open(pc, secret)
	if err != nil {
		return nil, err
	}
	return &HyperVSource{ProviderID: pc.ID, Settings: s, Host: p}, nil
}

// Enumerate lists the host's VMs and maps each to a candidate.
func (h *HyperVSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	vms, err := h.Host.ListVMs(ctx)
	if err != nil {
		return nil, err
	}
	var out []importer.Candidate
	for _, vm := range vms {
		if c, ok := h.Map(vm); ok {
			out = append(out, c)
		}
	}
	return importer.FinishCandidates(snaphyperv.Kind, out), nil
}

// Map turns one VM into a candidate. Only running VMs are imported unless
// include_powered_off is set ("Saved" and "Paused" VMs count as off: they
// cannot be patched until someone resumes them).
func (h *HyperVSource) Map(vm snaphyperv.VM) (importer.Candidate, bool) {
	if !h.Settings.IncludePoweredOff && vm.State != "Running" {
		return importer.Candidate{}, false
	}
	host := strings.ToLower(vm.FQDN)
	c := importer.Candidate{Name: vm.Name, OSName: vm.OSName, OSFamily: osFromText(vm.OSName)}
	if h.Settings.Name == "hostname" && host != "" {
		c.Name = host
	}
	c.Address = firstIPv4(usableIPs(vm.IPs))
	if h.Settings.Address == "hostname" || c.Address == "" {
		c.Address = host
	}
	// The VMId survives live migration and renames; it changes only when
	// a VM is imported as a copy, which is a different machine anyway.
	c.SourceID = vm.ID
	c.Target = &importer.SnapshotTarget{ProviderID: h.ProviderID, VMID: vm.ID, VMName: vm.Name}
	if vm.Host != "" {
		c.Tags = append(c.Tags, "hyperv-host:"+strings.ToLower(vm.Host))
	}
	return finish(c, h.Settings.Tags, ""), true
}

// usableIPs drops link-local addresses (fe80::/10, 169.254/16): Windows
// reports them on every adapter, and an APIPA address means DHCP failed,
// so neither is a way to reach the guest.
func usableIPs(ips []string) []string {
	var out []string
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		out = append(out, s)
	}
	return out
}
