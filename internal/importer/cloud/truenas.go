package cloud

import (
	"context"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/importer"
	snaptruenas "github.com/wilminator/patchwright/internal/snapshot/truenas"
)

// TrueNASSettings is a "truenas" import source's settings JSON.
//
//	{"include_powered_off": false, "domain": "lab.example", "tags": ["truenas"]}
//
// The TrueNAS API knows a VM's name, description and NIC MACs but not the
// guest's IP or hostname, so a candidate's address is the VM name plus
// domain ("web1.lab.example") when domain is set, else the bare VM name.
// Either must resolve in DNS for Patchwright to reach the guest; the admin
// can correct the address after the import. The description is used as an
// OS hint ("Debian 13", "Windows Server 2025").
type TrueNASSettings struct {
	IncludePoweredOff bool     `json:"include_powered_off,omitempty"`
	Domain            string   `json:"domain,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// TrueNASLister is the part of the truenas snapshot provider the source needs.
type TrueNASLister interface {
	ListVMs(ctx context.Context) ([]snaptruenas.VM, error)
}

// TrueNASSource implements importer.Source for one TrueNAS system.
type TrueNASSource struct {
	ProviderID int64
	Settings   TrueNASSettings
	NAS        TrueNASLister
}

func buildTrueNAS(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s TrueNASSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	p, err := snaptruenas.Open(pc, secret)
	if err != nil {
		return nil, err
	}
	return &TrueNASSource{ProviderID: pc.ID, Settings: s, NAS: p}, nil
}

// Enumerate lists the VMs and maps each to a candidate.
func (n *TrueNASSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	vms, err := n.NAS.ListVMs(ctx)
	if err != nil {
		return nil, err
	}
	var out []importer.Candidate
	for _, vm := range vms {
		if c, ok := n.Map(vm); ok {
			out = append(out, c)
		}
	}
	return importer.FinishCandidates(snaptruenas.Kind, out), nil
}

// Map turns one VM into a candidate (running only, unless
// include_powered_off).
func (n *TrueNASSource) Map(vm snaptruenas.VM) (importer.Candidate, bool) {
	if !n.Settings.IncludePoweredOff && vm.State != "RUNNING" {
		return importer.Candidate{}, false
	}
	name := lowerAll(vm.Name)
	c := importer.Candidate{Name: name, Address: name, OSName: vm.Description, OSFamily: osFromText(vm.Description)}
	if d := lowerAll(n.Settings.Domain); d != "" {
		c.Address = name + "." + d
	}
	// The VM UUID survives renames; the numeric id is what the API takes.
	c.SourceID = vm.UUID
	c.Target = &importer.SnapshotTarget{ProviderID: n.ProviderID, VMID: strconv.FormatInt(vm.ID, 10), VMName: vm.Name}
	c.Tags = append(c.Tags, "truenas")
	return finish(c, n.Settings.Tags, ""), true
}

func lowerAll(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
