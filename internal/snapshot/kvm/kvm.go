// Package kvm snapshots VMs on plain Linux KVM/libvirt hosts (RHEL, Rocky,
// Alma, Debian, Ubuntu, Fedora, Arch, ... running libvirtd or the modular
// virtqemud) by running virsh and the host's storage tools over a normal
// Patchwright transport.
//
// # How it talks to the host
//
// libvirt has a remote protocol, but speaking it from Go needs either the
// cgo binding (not possible: Patchwright is built with CGO_ENABLED=0) or a
// large pure-Go XDR client. virsh is installed wherever libvirt is, its
// output is stable, and Patchwright already knows how to run shell scripts
// on Linux machines, so this provider sends small POSIX shell scripts that
// call virsh, exactly like the Hyper-V provider sends PowerShell. Two ways
// to reach the host, the same choice as the Hyper-V provider:
//
//   - host_server_id (recommended): the KVM host is a server managed by
//     Patchwright; its own transports and credential are used, including
//     the agent tunnel. The server process injects SetConnector.
//   - address (+ port, host_key_fingerprint, sudo) with a secret
//     {"username", "password" | "private_key" (+ "passphrase")}: a direct
//     SSH connection to a host Patchwright does not manage.
//
// Every command asks for root (sudo -n when the credential allows it):
// virsh needs root or the "libvirt" group for qemu:///system, and zfs /
// lvcreate need root.
//
// # Snapshot methods
//
// libvirt has two kinds of snapshot, and neither covers every disk type:
//
//   - Internal snapshots (virsh snapshot-create-as) live inside qcow2
//     files and are reverted with one command (snapshot-revert). They only
//     work when every disk is qcow2. For a running VM libvirt saves the
//     RAM as well (a "checkpoint"; disk-only internal snapshots of a
//     running VM are not supported by QEMU), so the VM pauses for a few
//     seconds per GB of RAM and a revert resumes it in the running state.
//   - External snapshots (new overlay files) are what libvirt recommends,
//     but reverting them is still largely manual in libvirt (you have to
//     repoint disks and block-commit), which is exactly the step we need
//     to be reliable. So this provider does not use them.
//
// Disks on raw block devices (ZFS zvols, LVM logical volumes) are
// snapshotted by the storage layer instead: "zfs snapshot" (all zvols in
// one command, which ZFS makes atomic) or "lvcreate -s". To make those
// consistent the script first freezes the guest file systems through the
// QEMU guest agent (virsh domfsfreeze) or, without an agent, suspends the
// VM for the second the snapshot takes. Revert powers the VM off, rolls
// the volumes back (zfs rollback / lvconvert --merge) and starts it again.
//
// A VM must use one method for all its disks: mixed qcow2 + zvol VMs and
// raw image files are refused with snapshot.ErrUnsupported, because a
// snapshot that silently skipped a disk would "revert" to a broken state.
//
// # Settings
//
//	{"host_server_id": 12,     // OR address/port/host_key_fingerprint/sudo for direct SSH
//	 "uri": "qemu:///system",
//	 "consistency": "auto",    // auto | freeze | suspend | none (storage snapshots)
//	 "lvm_snapshot_size": "20%ORIGIN",
//	 "force_rollback": false,
//	 "agent_timeout_seconds": 300, "skip_agent_wait": false}
//
// Proxmox VE is not a libvirt host (it manages QEMU with its own qm tool
// and API) and is not supported by this provider.
package kvm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/ssh"
)

// Kind is the provider kind stored in the database. Never rename it.
const Kind = "kvm"

func init() { snapshot.Register(Kind, New) }

// Defaults for the waits. Variables so tests can shorten them.
var (
	defaultPollInterval = 3 * time.Second
	defaultAgentTimeout = 5 * time.Minute
)

// ErrAgentTimeout means a revert succeeded and the VM is running, but the
// QEMU guest agent did not answer in time. The disks are back at the
// snapshot; a human should look at the console.
var ErrAgentTimeout = errors.New("guest agent did not answer after revert")

// Settings is the provider's settings JSON (see the package comment).
type Settings struct {
	HostServerID int64 `json:"host_server_id,omitempty"`

	// Direct SSH. HostKeyFingerprint is required: there is no server
	// record to pin a trust-on-first-use key to, and a provider that
	// accepted any key would hand root on the hypervisor to whoever can
	// intercept the connection.
	Address            string `json:"address,omitempty"`
	Port               int    `json:"port,omitempty"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	// Sudo: the SSH user is not root but may run sudo without a password.
	Sudo bool `json:"sudo,omitempty"`

	// URI is the libvirt connection URI on the host. Default
	// qemu:///system (the system instance, where VMs normally live).
	URI string `json:"uri,omitempty"`
	// Consistency for storage (zvol/LVM) snapshots: "auto" freezes the
	// guest file systems when the guest agent answers and otherwise
	// suspends the VM; "freeze" fails without an agent; "suspend" always
	// pauses; "none" takes a plain crash-consistent snapshot.
	Consistency string `json:"consistency,omitempty"`
	// LVMSnapshotSize is the copy-on-write space for thick LVM snapshots
	// (lvcreate -l/-L syntax). If the VM writes more than this before the
	// snapshot is deleted, the snapshot becomes invalid. Thin volumes need
	// no size.
	LVMSnapshotSize string `json:"lvm_snapshot_size,omitempty"`
	// ForceRollback lets a ZFS revert destroy snapshots newer than ours
	// (zfs rollback -r). Off by default: those may be someone's backups.
	ForceRollback       bool `json:"force_rollback,omitempty"`
	AgentTimeoutSeconds int  `json:"agent_timeout_seconds,omitempty"`
	SkipAgentWait       bool `json:"skip_agent_wait,omitempty"`
}

// Secret is the provider's secret JSON, used only for direct SSH.
type Secret struct {
	Username   string `json:"username"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

// Connector opens a transport to a Patchwright-managed server. Same shape
// as hyperv.Connector; each provider package keeps its own hook so neither
// depends on the other.
type Connector func(ctx context.Context, serverID int64) (transport.Transport, error)

var (
	connMu    sync.RWMutex
	connector Connector
)

// SetConnector installs the function used for host_server_id. The server
// binary calls it once at startup (see internal/server/kvm.go). It is a
// package-level hook because snapshot.Constructor has no place for runtime
// dependencies.
func SetConnector(c Connector) {
	connMu.Lock()
	defer connMu.Unlock()
	connector = c
}

func currentConnector() Connector {
	connMu.RLock()
	defer connMu.RUnlock()
	return connector
}

// Provider implements snapshot.Provider for a libvirt host.
type Provider struct {
	settings Settings
	dial     func(ctx context.Context) (transport.Transport, error)

	pollInterval time.Duration
	agentTimeout time.Duration
}

// New validates the config and returns a Provider. It does not connect.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	p, err := Open(cfg, secret)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// lvmSize accepts what lvcreate accepts for -l (extents or %ORIGIN/%FREE/
// %VG) or -L (size with unit). Validated because it is put on a command
// line.
var lvmSize = regexp.MustCompile(`^[0-9]+(%(ORIGIN|FREE|VG|PVS)|[bBsSkKmMgGtT])?$`)

// Open is New with the concrete type, for the kvm import source.
func Open(cfg snapshot.ProviderConfig, secret []byte) (*Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	p := &Provider{settings: s, pollInterval: defaultPollInterval, agentTimeout: defaultAgentTimeout}
	if s.URI == "" {
		p.settings.URI = "qemu:///system"
	}
	switch s.Consistency {
	case "":
		p.settings.Consistency = "auto"
	case "auto", "freeze", "suspend", "none":
	default:
		return nil, fmt.Errorf("kvm: consistency %q must be auto, freeze, suspend or none", s.Consistency)
	}
	if s.LVMSnapshotSize == "" {
		p.settings.LVMSnapshotSize = "20%ORIGIN"
	} else if !lvmSize.MatchString(s.LVMSnapshotSize) {
		return nil, fmt.Errorf("kvm: lvm_snapshot_size %q is not an lvcreate size (e.g. 20%%ORIGIN or 10G)", s.LVMSnapshotSize)
	}
	if s.AgentTimeoutSeconds < 0 {
		return nil, errors.New("kvm: agent_timeout_seconds must be >= 0")
	}
	if s.AgentTimeoutSeconds > 0 {
		p.agentTimeout = time.Duration(s.AgentTimeoutSeconds) * time.Second
	}

	switch {
	case s.HostServerID != 0 && s.Address != "":
		return nil, errors.New("kvm: set either host_server_id or address, not both")
	case s.HostServerID != 0:
		id := s.HostServerID
		p.dial = func(ctx context.Context) (transport.Transport, error) {
			c := currentConnector()
			if c == nil {
				return nil, errors.New("kvm: host_server_id needs the server connector, which this process does not have")
			}
			t, err := c(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("kvm: connect to host server %d: %w", id, err)
			}
			return t, nil
		}
	case s.Address != "":
		var sec Secret
		if err := snapshot.DecodeSecret(secret, &sec); err != nil {
			return nil, err
		}
		if sec.Username == "" || sec.Password == "" && sec.PrivateKey == "" {
			return nil, errors.New("kvm: direct SSH (address) needs a secret with username and password or private_key")
		}
		if s.HostKeyFingerprint == "" {
			return nil, errors.New("kvm: direct SSH needs host_key_fingerprint (\"SHA256:...\", from ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub on the host)")
		}
		sc := ssh.Config{Address: s.Address, Port: s.Port, Username: sec.Username, Password: sec.Password,
			PrivateKey: sec.PrivateKey, Passphrase: sec.Passphrase, Sudo: s.Sudo, HostKeyFingerprint: s.HostKeyFingerprint}
		p.dial = func(ctx context.Context) (transport.Transport, error) {
			c, err := ssh.Dial(ctx, sc)
			if err != nil {
				return nil, fmt.Errorf("kvm: %w", err)
			}
			return c, nil
		}
	default:
		return nil, errors.New("kvm: settings need host_server_id (a managed server that is the KVM host) or address (direct SSH)")
	}
	return p, nil
}

// Kind returns "kvm".
func (p *Provider) Kind() string { return Kind }

func (p *Provider) with(ctx context.Context, fn func(t transport.Transport) error) error {
	t, err := p.dial(ctx)
	if err != nil {
		return err
	}
	defer t.Close()
	return fn(t)
}

// Test checks that virsh runs and can reach the libvirt daemon as the
// account Patchwright uses. A non-root account outside the "libvirt"
// group gets "authentication unavailable" or "permission denied" here.
func (p *Provider) Test(ctx context.Context) error {
	return p.with(ctx, func(t transport.Transport) error {
		_, err := p.run(ctx, t, "test", `command -v virsh >/dev/null || { echo "virsh is not installed (package libvirt-client / libvirt-clients)" >&2; exit 1; }
virsh -q -c "$URI" list --all --uuid >/dev/null`)
		return err
	})
}

// ---- Locate ----

// Locate finds the domain. Order: explicit vm_id (a domain UUID, a domain
// name, or a NIC MAC address), explicit vm_name; otherwise the server's
// address against guest IPs (agent, DHCP lease, ARP), then its hostname
// against the guest's own hostname (agent) and the domain name.
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	vms, err := p.ListVMs(ctx)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var match []VM
	switch {
	case t.VMID != "":
		id := strings.ToLower(strings.TrimSpace(t.VMID))
		if mac, err := net.ParseMAC(id); err == nil {
			match = filter(vms, func(vm VM) bool { return hasMAC(vm, mac) })
		} else {
			match = filter(vms, func(vm VM) bool { return vm.UUID == id || vm.Name == t.VMID })
		}
	case t.VMName != "":
		match = filter(vms, func(vm VM) bool { return vm.Name == t.VMName })
	default:
		match = guess(vms, t)
	}
	switch len(match) {
	case 0:
		return snapshot.VMRef{}, fmt.Errorf("kvm: %w for server %q (%s)", snapshot.ErrVMNotFound, t.Hostname, t.Address)
	case 1:
		vm := match[0]
		return snapshot.VMRef{Kind: Kind, ID: vm.UUID, Name: vm.Name}, nil
	default:
		names := make([]string, len(match))
		for i, m := range match {
			names[i] = m.Name + " (" + m.UUID + ")"
		}
		return snapshot.VMRef{}, fmt.Errorf("kvm: %w: %s", snapshot.ErrAmbiguous, strings.Join(names, ", "))
	}
}

func guess(vms []VM, t snapshot.Target) []VM {
	if ip := net.ParseIP(t.Address); ip != nil {
		if m := filter(vms, func(vm VM) bool { return hasIP(vm, ip) }); len(m) > 0 {
			return m
		}
	}
	names := hostNames(t)
	if len(names) == 0 {
		return nil
	}
	if m := filter(vms, func(vm VM) bool { return vm.GuestHostname != "" && matchesHost(vm.GuestHostname, names) }); len(m) > 0 {
		return m
	}
	return filter(vms, func(vm VM) bool { return matchesHost(vm.Name, names) })
}

func hasIP(vm VM, ip net.IP) bool {
	for _, a := range vm.IPs {
		if g := net.ParseIP(a); g != nil && g.Equal(ip) {
			return true
		}
	}
	return false
}

func hasMAC(vm VM, mac net.HardwareAddr) bool {
	for _, m := range vm.MACs {
		if hw, err := net.ParseMAC(m); err == nil && hw.String() == mac.String() {
			return true
		}
	}
	return false
}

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

// matchesHost lets a short name match an FQDN with the same first label
// ("web1" matches "web1.corp.example") but not two different FQDNs that
// merely share a first label. (Same rule as the Hyper-V provider.)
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

func filter(vms []VM, keep func(VM) bool) []VM {
	var out []VM
	for _, vm := range vms {
		if keep(vm) {
			out = append(out, vm)
		}
	}
	return out
}
