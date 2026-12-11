package cloud

import (
	"context"

	"github.com/wilminator/patchwright/internal/importer"
	snapkvm "github.com/wilminator/patchwright/internal/snapshot/kvm"
)

// KVMSettings is a "kvm" import source's settings JSON.
//
//	{"include_powered_off": false,
//	 "address": "ip",     // ip (guest IP) | hostname (guest hostname)
//	 "name": "domain",    // domain (libvirt domain name) | hostname (guest hostname)
//	 "tags": ["kvm"]}
//
// Guest IPs come from the QEMU guest agent, the DHCP leases of libvirt's
// own networks, or the host's ARP table; the guest hostname needs the
// agent (package qemu-guest-agent in the guest, plus a guest agent channel
// in the domain, which virt-install and virt-manager add by default). A
// VM without any of these is imported by its domain name.
type KVMSettings struct {
	IncludePoweredOff bool     `json:"include_powered_off,omitempty"`
	Address           string   `json:"address,omitempty"`
	Name              string   `json:"name,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// KVMLister is the part of the kvm snapshot provider the source needs.
type KVMLister interface {
	ListVMs(ctx context.Context) ([]snapkvm.VM, error)
}

// KVMSource implements importer.Source for one libvirt host, borrowing a
// "kvm" snapshot provider for how to reach it (like HyperVSource).
type KVMSource struct {
	ProviderID int64
	Settings   KVMSettings
	Host       KVMLister
}

func buildKVM(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s KVMSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var err error
	if s.Address, err = addressMode(snapkvm.Kind, s.Address, "ip", "hostname"); err != nil {
		return nil, err
	}
	if s.Name, err = addressMode(snapkvm.Kind, s.Name, "domain", "hostname"); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	p, err := snapkvm.Open(pc, secret)
	if err != nil {
		return nil, err
	}
	return &KVMSource{ProviderID: pc.ID, Settings: s, Host: p}, nil
}

// Enumerate lists the host's domains and maps each to a candidate.
func (k *KVMSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	vms, err := k.Host.ListVMs(ctx)
	if err != nil {
		return nil, err
	}
	var out []importer.Candidate
	for _, vm := range vms {
		if c, ok := k.Map(vm); ok {
			out = append(out, c)
		}
	}
	return importer.FinishCandidates(snapkvm.Kind, out), nil
}

// Map turns one domain into a candidate. Only running domains are
// imported unless include_powered_off is set (a paused domain counts as
// off). libvirt does not know the guest OS, so OS family and transports
// are left for the first connection's fact gathering to fill in.
func (k *KVMSource) Map(vm snapkvm.VM) (importer.Candidate, bool) {
	if !k.Settings.IncludePoweredOff && vm.State != "running" {
		return importer.Candidate{}, false
	}
	c := importer.Candidate{Name: vm.Name}
	if k.Settings.Name == "hostname" && vm.GuestHostname != "" {
		c.Name = vm.GuestHostname
	}
	c.Address = firstIPv4(vm.IPs)
	if k.Settings.Address == "hostname" || c.Address == "" {
		c.Address = vm.GuestHostname
	}
	// The domain UUID survives renames and host reboots.
	c.SourceID = vm.UUID
	c.Target = &importer.SnapshotTarget{ProviderID: k.ProviderID, VMID: vm.UUID, VMName: vm.Name}
	c.Tags = append(c.Tags, "kvm")
	return finish(c, k.Settings.Tags, ""), true
}
