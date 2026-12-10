package cloud

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snapazure "github.com/wilminator/patchwright/internal/snapshot/azure"
)

// AzureSettings is an "azure" import source's settings JSON.
//
//	{"resource_groups": ["rg-prod"], // default: the whole subscription
//	 "address": "private_ip",        // private_ip | computer_name | vm_name
//	 "tag_keys": ["env"],            // copied as tags "env:prod"
//	 "group_tag": "patch-group",     // tag whose value suggests a group
//	 "tags": ["azure"]}
//
// RBAC: "Reader" on the subscription or resource groups (VMs + NICs).
type AzureSettings struct {
	ResourceGroups []string `json:"resource_groups,omitempty"`
	Address        string   `json:"address,omitempty"`
	TagKeys        []string `json:"tag_keys,omitempty"`
	GroupTag       string   `json:"group_tag,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// AzureAPI lists what the importer needs. Listing every NIC once is far
// cheaper than one GET per VM: two paged calls cover the subscription.
type AzureAPI interface {
	ListVMs(ctx context.Context) ([]armcompute.VirtualMachine, error)
	ListNICs(ctx context.Context) ([]armnetwork.Interface, error)
}

// AzureSource implements importer.Source for Azure VMs.
type AzureSource struct {
	ProviderID int64
	Settings   AzureSettings
	API        AzureAPI
}

func buildAzure(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s AzureSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var err error
	if s.Address, err = addressMode("azure", s.Address, "private_ip", "computer_name", "vm_name"); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	var ps snapazure.Settings
	if err := snapshot.DecodeSettings(pc.Settings, &ps); err != nil {
		return nil, err
	}
	var sec snapazure.Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if ps.SubscriptionID == "" {
		return nil, errors.New("azure: provider has no subscription_id")
	}
	return &AzureSource{ProviderID: pc.ID, Settings: s, API: &azureSDK{sub: ps.SubscriptionID, sec: sec}}, nil
}

// Enumerate lists VMs (filtered to the resource groups) with their
// primary NIC's private IP.
func (a *AzureSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	vms, err := a.API.ListVMs(ctx)
	if err != nil {
		return nil, fmt.Errorf("azure: list vms: %w", err)
	}
	ips := map[string]string{} // lower-cased NIC id -> private IP
	if a.Settings.Address == "private_ip" {
		nics, err := a.API.ListNICs(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure: list network interfaces: %w", err)
		}
		for _, n := range nics {
			if ip := nicIP(n); ip != "" && n.ID != nil {
				ips[strings.ToLower(*n.ID)] = ip
			}
		}
	}
	var out []importer.Candidate
	for _, vm := range vms {
		if vm.ID == nil {
			continue
		}
		rid, err := arm.ParseResourceID(*vm.ID)
		if err != nil || !a.wantRG(rid.ResourceGroupName) {
			continue
		}
		out = append(out, a.Map(vm, rid.ResourceGroupName, ips))
	}
	return importer.FinishCandidates(importer.KindAzure, out), nil
}

func (a *AzureSource) wantRG(rg string) bool {
	if len(a.Settings.ResourceGroups) == 0 {
		return true
	}
	for _, w := range a.Settings.ResourceGroups {
		if strings.EqualFold(w, rg) {
			return true
		}
	}
	return false
}

// nicIP returns the primary (else first) IP configuration's private IP.
func nicIP(n armnetwork.Interface) string {
	if n.Properties == nil {
		return ""
	}
	first := ""
	for _, c := range n.Properties.IPConfigurations {
		if c == nil || c.Properties == nil || c.Properties.PrivateIPAddress == nil {
			continue
		}
		if c.Properties.Primary != nil && *c.Properties.Primary {
			return *c.Properties.PrivateIPAddress
		}
		if first == "" {
			first = *c.Properties.PrivateIPAddress
		}
	}
	return first
}

// Map turns one VM into a candidate.
func (a *AzureSource) Map(vm armcompute.VirtualMachine, rg string, ips map[string]string) importer.Candidate {
	name := deref(vm.Name)
	tags := map[string]string{}
	for k, v := range vm.Tags {
		tags[k] = deref(v)
	}
	c := importer.Candidate{SourceID: strings.ToLower(deref(vm.ID)), Name: strings.ToLower(name)}
	computer := ""
	if p := vm.Properties; p != nil {
		if p.OSProfile != nil {
			computer = strings.ToLower(deref(p.OSProfile.ComputerName))
		}
		if p.StorageProfile != nil {
			if d := p.StorageProfile.OSDisk; d != nil && d.OSType != nil {
				c.OSFamily = strings.ToLower(string(*d.OSType)) // "Windows" | "Linux"
			}
			if ir := p.StorageProfile.ImageReference; ir != nil {
				c.OSName = strings.TrimSpace(deref(ir.Offer) + " " + deref(ir.SKU))
			}
		}
		if p.NetworkProfile != nil {
			var first string
			for _, ref := range p.NetworkProfile.NetworkInterfaces {
				if ref == nil || ref.ID == nil {
					continue
				}
				ip := ips[strings.ToLower(*ref.ID)]
				if ref.Properties != nil && ref.Properties.Primary != nil && *ref.Properties.Primary && ip != "" {
					first = ip
					break
				}
				if first == "" {
					first = ip
				}
			}
			if a.Settings.Address == "private_ip" {
				c.Address = first
			}
		}
	}
	if a.Settings.Address == "computer_name" || c.Address == "" {
		c.Address = computer
	}
	if c.Address == "" {
		c.Address = c.Name
	}
	c.Tags = tagsFrom(tags, a.Settings.TagKeys)
	c.Target = &importer.SnapshotTarget{ProviderID: a.ProviderID, VMID: deref(vm.ID), VMName: name, ResourceGroup: rg}
	return finish(c, a.Settings.Tags, tagValue(tags, a.Settings.GroupTag))
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// azureSDK implements AzureAPI with the ARM SDK. Clients are created on
// first use so building a source (at save time) does not authenticate.
type azureSDK struct {
	sub  string
	sec  snapazure.Secret
	cred azcore.TokenCredential
}

func (a *azureSDK) credential() (azcore.TokenCredential, error) {
	if a.cred != nil {
		return a.cred, nil
	}
	var err error
	if a.sec.ClientID != "" {
		a.cred, err = azidentity.NewClientSecretCredential(a.sec.TenantID, a.sec.ClientID, a.sec.ClientSecret, nil)
	} else {
		a.cred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("azure: credential: %w", err)
	}
	return a.cred, nil
}

func (a *azureSDK) ListVMs(ctx context.Context) ([]armcompute.VirtualMachine, error) {
	cred, err := a.credential()
	if err != nil {
		return nil, err
	}
	c, err := armcompute.NewVirtualMachinesClient(a.sub, cred, nil)
	if err != nil {
		return nil, err
	}
	var out []armcompute.VirtualMachine
	for p := c.NewListAllPager(nil); p.More(); {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Value {
			if v != nil {
				out = append(out, *v)
			}
		}
	}
	return out, nil
}

func (a *azureSDK) ListNICs(ctx context.Context) ([]armnetwork.Interface, error) {
	cred, err := a.credential()
	if err != nil {
		return nil, err
	}
	c, err := armnetwork.NewInterfacesClient(a.sub, cred, nil)
	if err != nil {
		return nil, err
	}
	var out []armnetwork.Interface
	for p := c.NewListAllPager(nil); p.More(); {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, n := range page.Value {
			if n != nil {
				out = append(out, *n)
			}
		}
	}
	return out, nil
}
