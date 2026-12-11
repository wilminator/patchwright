// Package cloud imports VMs from cloud and hypervisor inventories: AWS
// EC2, Azure, VMware vSphere, Nutanix AHV, Microsoft Hyper-V, KVM/libvirt
// hosts and TrueNAS.
//
// Each cloud source borrows a snapshot provider (internal/snapshot) of the
// same kind for its endpoint and sealed credentials, so an admin configures
// each vCenter / AWS account once. The source's own settings only say what
// to import (regions, filters, which address to use). Because the VM ids
// are known here, an import can also create the server's snapshot target,
// so snapshots work without Locate having to guess the VM.
//
// The vendor calls sit behind small interfaces (EC2API, AzureAPI) or are
// plain HTTP (Nutanix) / govmomi (vcsim in tests), so mapping logic is
// tested without real accounts.
package cloud

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snaphyperv "github.com/wilminator/patchwright/internal/snapshot/hyperv"
)

func init() {
	importer.Register(importer.KindAWS, buildAWS)
	importer.Register(importer.KindAzure, buildAzure)
	importer.Register(importer.KindVMware, buildVMware)
	importer.Register(importer.KindNutanix, buildNutanix)
	importer.Register(snaphyperv.Kind, buildHyperV)
	importer.Register(importer.KindKVM, buildKVM)
	importer.Register(importer.KindTrueNAS, buildTrueNAS)
}

// provider loads the borrowed snapshot provider and checks its kind. It
// reads the database (through env), never the cloud, so it is fine to call
// from a Builder.
func provider(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (snapshot.ProviderConfig, []byte, error) {
	if cfg.ProviderID == nil {
		return snapshot.ProviderConfig{}, nil, fmt.Errorf("%s: provider_id is required", cfg.Kind)
	}
	if env.Provider == nil {
		return snapshot.ProviderConfig{}, nil, errors.New("snapshot providers unavailable")
	}
	p, secret, err := env.Provider(ctx, *cfg.ProviderID)
	if err != nil {
		return p, nil, err
	}
	if p.Kind != cfg.Kind {
		return p, nil, fmt.Errorf("%s: provider %q is a %s provider", cfg.Kind, p.Name, p.Kind)
	}
	return p, secret, nil
}

// addressMode validates an "address" setting against the allowed values;
// the first allowed value is the default.
func addressMode(kind, v string, allowed ...string) (string, error) {
	if v == "" {
		return allowed[0], nil
	}
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s: address %q must be one of %s", kind, v, strings.Join(allowed, ", "))
}

// tagsFrom copies selected cloud tags as Patchwright tags "key:value".
func tagsFrom(cloudTags map[string]string, keys []string) []string {
	var out []string
	for _, k := range keys {
		for ck, v := range cloudTags {
			if strings.EqualFold(ck, k) && v != "" {
				out = append(out, k+":"+v)
			}
		}
	}
	sort.Strings(out)
	return out
}

// tagValue reads one cloud tag case-insensitively.
func tagValue(cloudTags map[string]string, key string) string {
	if key == "" {
		return ""
	}
	for k, v := range cloudTags {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

// firstIPv4 prefers an IPv4 address (what SSH/WinRM targets usually are).
func firstIPv4(ips []string) string {
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			return ip
		}
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// osFromText guesses linux/windows from a free-text OS description.
func osFromText(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "windows"):
		return "windows"
	case l == "":
		return ""
	}
	for _, w := range []string{"linux", "ubuntu", "debian", "red hat", "rhel", "centos", "rocky", "alma", "oracle", "suse", "fedora", "amazon"} {
		if strings.Contains(l, w) {
			return "linux"
		}
	}
	return ""
}

// finish sets transports from the OS hint and static tags/group.
func finish(c importer.Candidate, tags []string, group string) importer.Candidate {
	if c.OSFamily != "" {
		c.Transports = importer.DefaultTransports(c.OSFamily)
	}
	c.Tags = append(c.Tags, tags...)
	if group != "" {
		c.Groups = []string{group}
	}
	if c.Address == "" {
		c.Address = c.Name
	}
	return c
}
