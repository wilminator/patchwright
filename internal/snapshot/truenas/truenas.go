// Package truenas snapshots virtual machines on TrueNAS (Community
// Edition / SCALE 25.04.2 and later, including 25.10 "Goldeye" and 26)
// through the TrueNAS JSON-RPC 2.0 WebSocket API.
//
// # Why the API and not virsh
//
// TrueNAS VMs are QEMU/KVM domains run by libvirt, so the kvm provider
// could in principle drive them over SSH (its libvirt socket is
// /run/truenas_libvirt/libvirt-sock). But TrueNAS is an appliance: the
// middleware owns the VM definitions and rewrites libvirt's state from its
// own database, and changes made behind its back are unsupported. The API
// is the supported interface, needs only an API key (no shell account on
// the NAS), and exposes everything we need: vm.* to find, stop and start
// VMs and pool.snapshot.* to snapshot and roll back the zvols that back
// their disks.
//
// # Which TrueNAS virtualization
//
// TrueNAS 25.04.0/.1 briefly replaced libvirt VMs with Incus instances
// (virt.instance.*). 25.04.2 brought the libvirt "classic" VMs back, 25.10
// split Incus into "Containers" (LXC) while keeping those VMs, and 26
// removes the 25.04.0-era Incus VMs entirely. So this provider targets
// classic VMs (vm.* API); Incus VMs created on 25.04.0/.1 are not
// supported (they must be re-created as VMs to survive the move to 26
// anyway), and LXC containers are not VMs.
//
// # How a snapshot works
//
// A TrueNAS VM disk is a DISK device whose path is /dev/zvol/<dataset>.
// Snapshot = pool.snapshot.create on each zvol while the VM runs:
// crash-consistent, like pulling the power cord, which journaling file
// systems recover from (the same guarantee as an EBS snapshot). With
// suspend_vm the VM is paused for the second that takes, which also makes
// a multi-disk VM consistent across its disks. RAW devices that point at
// a file and anything that is not a zvol are refused with
// snapshot.ErrUnsupported.
//
// Revert = check the snapshots still exist and that no newer snapshot of
// the zvol exists (a ZFS rollback can only go to the latest snapshot; going
// further back destroys the newer ones, and on a NAS those are often a
// periodic snapshot task's backups), power the VM off, pool.snapshot.rollback
// each zvol, start the VM again if it was running and wait until TrueNAS
// reports it RUNNING. force_rollback allows destroying newer snapshots.
//
// # Settings
//
//	{"address": "truenas.lan",   // host or host:port of the web UI (HTTPS)
//	 "username": "truenas_admin",// the user the API key belongs to
//	 "insecure": false,          // skip TLS verification (self-signed cert)
//	 "api_version": "current",   // or a pinned version such as "v25.10.0"
//	 "suspend_vm": false,
//	 "force_rollback": false,
//	 "start_timeout_seconds": 300}
//
// Secret JSON: {"api_key": "..."}
package truenas

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
)

// Kind is the provider kind stored in the database. Never rename it.
const Kind = "truenas"

func init() { snapshot.Register(Kind, New) }

var (
	defaultPollInterval = 3 * time.Second
	defaultStartTimeout = 5 * time.Minute
)

// ErrStartTimeout means the disks were reverted and the VM was started,
// but TrueNAS did not report it RUNNING in time.
var ErrStartTimeout = errors.New("vm not running after revert")

// Settings is the provider's settings JSON (see the package comment).
type Settings struct {
	Address             string `json:"address"`
	Username            string `json:"username"`
	Insecure            bool   `json:"insecure,omitempty"`
	APIVersion          string `json:"api_version,omitempty"`
	SuspendVM           bool   `json:"suspend_vm,omitempty"`
	ForceRollback       bool   `json:"force_rollback,omitempty"`
	StartTimeoutSeconds int    `json:"start_timeout_seconds,omitempty"`
}

// Secret is the provider's secret JSON.
type Secret struct {
	APIKey string `json:"api_key"`
}

// Provider implements snapshot.Provider for one TrueNAS system.
type Provider struct {
	settings     Settings
	apiKey       string
	pollInterval time.Duration
	startTimeout time.Duration
}

var apiVersion = regexp.MustCompile(`^(current|v[0-9][0-9.]*)$`)

// New validates the config and returns a Provider. It does not connect.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	p, err := Open(cfg, secret)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// Open is New with the concrete type, for the truenas import source.
func Open(cfg snapshot.ProviderConfig, secret []byte) (*Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var sec Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	s.Address = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s.Address), "https://"), "/")
	switch {
	case s.Address == "" || strings.ContainsAny(s.Address, "/?#@ "):
		return nil, errors.New("truenas: address must be the host name or host:port of the TrueNAS web UI")
	case s.Username == "":
		return nil, errors.New("truenas: username is required (the TrueNAS user the API key belongs to, e.g. truenas_admin)")
	case sec.APIKey == "":
		return nil, errors.New("truenas: secret needs api_key")
	case s.StartTimeoutSeconds < 0:
		return nil, errors.New("truenas: start_timeout_seconds must be >= 0")
	}
	if s.APIVersion == "" {
		s.APIVersion = "current"
	}
	if !apiVersion.MatchString(s.APIVersion) {
		return nil, fmt.Errorf("truenas: api_version %q must be \"current\" or like \"v25.10.0\"", s.APIVersion)
	}
	p := &Provider{settings: s, apiKey: sec.APIKey, pollInterval: defaultPollInterval, startTimeout: defaultStartTimeout}
	if s.StartTimeoutSeconds > 0 {
		p.startTimeout = time.Duration(s.StartTimeoutSeconds) * time.Second
	}
	return p, nil
}

// Kind returns "truenas".
func (p *Provider) Kind() string { return Kind }

func (p *Provider) with(ctx context.Context, fn func(c *client) error) error {
	c, err := dial(ctx, p.settings, p.apiKey)
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

// Test logs in and lists VMs, which needs the key's user to have at least
// the VM_READ role.
func (p *Provider) Test(ctx context.Context) error {
	return p.with(ctx, func(c *client) error {
		_, err := listVMs(ctx, c)
		return err
	})
}

// ---- VMs ----

// VM is one TrueNAS virtual machine.
type VM struct {
	ID          int64
	UUID        string
	Name        string
	Description string
	State       string   // RUNNING, STOPPED, SUSPENDED
	MACs        []string // lower case
	Zvols       []string // datasets of DISK devices
	// Unsupported lists disks that are not zvols (RAW files, ...).
	Unsupported []string
}

type wireDevice struct {
	DType      string         `json:"dtype"` // 24.10/25.04 put it here...
	Attributes map[string]any `json:"attributes"`
}

func (d wireDevice) dtype() string {
	if d.DType != "" {
		return d.DType
	}
	s, _ := d.Attributes["dtype"].(string) // ...25.10+ inside attributes
	return s
}

func (d wireDevice) attr(k string) string {
	s, _ := d.Attributes[k].(string)
	return s
}

type wireVM struct {
	ID          int64  `json:"id"`
	UUID        string `json:"uuid"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      struct {
		State string `json:"state"`
	} `json:"status"`
	Devices []wireDevice `json:"devices"`
}

func (w wireVM) vm() VM {
	vm := VM{ID: w.ID, UUID: strings.ToLower(w.UUID), Name: w.Name, Description: w.Description, State: w.Status.State}
	for _, d := range w.Devices {
		switch d.dtype() {
		case "NIC":
			if m := d.attr("mac"); m != "" {
				vm.MACs = append(vm.MACs, strings.ToLower(m))
			}
		case "DISK":
			if ds, ok := strings.CutPrefix(d.attr("path"), "/dev/zvol/"); ok {
				vm.Zvols = append(vm.Zvols, ds)
			} else {
				vm.Unsupported = append(vm.Unsupported, d.attr("path"))
			}
		case "RAW":
			// A disk image file on a dataset. Snapshotting the dataset
			// would also capture (and a rollback would also undo)
			// everything else stored there.
			vm.Unsupported = append(vm.Unsupported, d.attr("path"))
		}
	}
	return vm
}

func listVMs(ctx context.Context, c *client) ([]VM, error) {
	var ws []wireVM
	if err := c.call(ctx, "vm.query", nil, &ws); err != nil {
		return nil, err
	}
	out := make([]VM, len(ws))
	for i, w := range ws {
		out[i] = w.vm()
	}
	return out, nil
}

func getVM(ctx context.Context, c *client, id string) (VM, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return VM{}, fmt.Errorf("truenas: bad vm id %q", id)
	}
	var ws []wireVM
	if err := c.call(ctx, "vm.query", []any{[]any{[]any{"id", "=", n}}}, &ws); err != nil {
		return VM{}, err
	}
	if len(ws) == 0 {
		return VM{}, fmt.Errorf("truenas: %w: vm id %d", snapshot.ErrVMNotFound, n)
	}
	return ws[0].vm(), nil
}

// ListVMs returns every VM.
func (p *Provider) ListVMs(ctx context.Context) ([]VM, error) {
	var out []VM
	err := p.with(ctx, func(c *client) (err error) {
		out, err = listVMs(ctx, c)
		return err
	})
	return out, err
}

// Locate finds the VM. Explicit vm_id may be the TrueNAS VM id (a small
// number), its UUID or a NIC MAC address; vm_name is the VM name
// (case-insensitive). Otherwise the server's hostname is matched against
// VM names. The API knows no guest IP addresses, so a server known only by
// IP needs vm_name or vm_id (the import source sets them).
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	vms, err := p.ListVMs(ctx)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var match []VM
	switch id := strings.ToLower(strings.TrimSpace(t.VMID)); {
	case id != "":
		mac, macErr := net.ParseMAC(id)
		match = filter(vms, func(vm VM) bool {
			if macErr == nil {
				for _, m := range vm.MACs {
					if hw, err := net.ParseMAC(m); err == nil && hw.String() == mac.String() {
						return true
					}
				}
				return false
			}
			return strconv.FormatInt(vm.ID, 10) == id || vm.UUID == id
		})
	case t.VMName != "":
		match = filter(vms, func(vm VM) bool { return strings.EqualFold(vm.Name, t.VMName) })
	default:
		names := hostNames(t)
		match = filter(vms, func(vm VM) bool { return matchesHost(vm.Name, names) })
	}
	switch len(match) {
	case 0:
		return snapshot.VMRef{}, fmt.Errorf("truenas: %w for server %q (%s); set vm_name on the target", snapshot.ErrVMNotFound, t.Hostname, t.Address)
	case 1:
		vm := match[0]
		return snapshot.VMRef{Kind: Kind, ID: strconv.FormatInt(vm.ID, 10), Name: vm.Name, Extra: map[string]string{"uuid": vm.UUID}}, nil
	default:
		var names []string
		for _, m := range match {
			names = append(names, fmt.Sprintf("%s (id %d)", m.Name, m.ID))
		}
		return snapshot.VMRef{}, fmt.Errorf("truenas: %w: %s", snapshot.ErrAmbiguous, strings.Join(names, ", "))
	}
}

func hostNames(t snapshot.Target) []string {
	var out []string
	for _, n := range []string{t.Hostname, t.Address} {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && net.ParseIP(n) == nil {
			out = append(out, n)
		}
	}
	return out
}

// matchesHost: TrueNAS VM names are letters and digits only, so they are
// compared with the first label of the server's name ("web1" matches
// "web1.lab.example"), ignoring case and any '-' or '_' the server's name
// has that the VM name cannot.
func matchesHost(vmName string, names []string) bool {
	clean := func(s string) string {
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
		return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(s))
	}
	v := clean(vmName)
	for _, n := range names {
		if v != "" && v == clean(n) {
			return true
		}
	}
	return false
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

// ---- Snapshot ----

// Snapshot snapshots every zvol of the VM. opts.Quiesce is treated like
// suspend_vm: TrueNAS exposes no guest-agent file system freeze, and a
// paused VM is the closest consistent state it offers.
func (p *Provider) Snapshot(ctx context.Context, ref snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: Kind, VM: ref, Name: name, ID: name, Extra: map[string]string{}}
	err := p.with(ctx, func(c *client) error {
		vm, err := getVM(ctx, c, ref.ID)
		if err != nil {
			return err
		}
		if len(vm.Unsupported) > 0 {
			return fmt.Errorf("truenas: %w: VM %s has disks that are not zvols: %s", snapshot.ErrUnsupported, vm.Name, strings.Join(vm.Unsupported, ", "))
		}
		if len(vm.Zvols) == 0 {
			return fmt.Errorf("truenas: %w: VM %s has no zvol disks", snapshot.ErrUnsupported, vm.Name)
		}
		out.Extra["power_state"] = vm.State
		if (p.settings.SuspendVM || opts.Quiesce) && vm.State == "RUNNING" {
			if err := c.callJob(ctx, "vm.suspend", []any{vm.ID}, p.pollInterval); err != nil {
				return err
			}
			out.Extra["suspended"] = "true"
			defer func() {
				// Resume even if ctx was cancelled: leaving the VM paused
				// is an outage. A fresh, bounded context is used.
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
				defer cancel()
				_ = c.callJob(rctx, "vm.resume", []any{vm.ID}, p.pollInterval)
			}()
		}
		for _, ds := range vm.Zvols {
			if err := c.call(ctx, "pool.snapshot.create", []any{map[string]any{"dataset": ds, "name": name}}, nil); err != nil {
				return err
			}
			out.Disks = append(out.Disks, snapshot.DiskSnapshot{DiskID: ds, SnapshotID: ds + "@" + name})
		}
		out.CreatedAt = time.Now().UTC()
		return nil
	})
	return out, err
}

// txg is a ZFS transaction group number. The API documents createtxg as a
// string; older releases sent a number. Accept both.
type txg uint64

func (t *txg) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	n, err := strconv.ParseUint(s, 10, 64)
	*t = txg(n)
	return err
}

type wireSnap struct {
	ID        string `json:"id"`
	CreateTxg txg    `json:"createtxg"`
}

func querySnaps(ctx context.Context, c *client, field, value string) ([]wireSnap, error) {
	var out []wireSnap
	err := c.call(ctx, "pool.snapshot.query", []any{[]any{[]any{field, "=", value}}, map[string]any{"select": []string{"id", "createtxg"}}}, &out)
	return out, err
}

// ---- Revert ----

// Revert rolls every zvol back. All checks happen before the VM is
// powered off, so a refused revert leaves it untouched.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	return p.with(ctx, func(c *client) error {
		for _, d := range s.Disks {
			mine, err := querySnaps(ctx, c, "id", d.SnapshotID)
			if err != nil {
				return err
			}
			if len(mine) == 0 {
				return fmt.Errorf("truenas: snapshot %s no longer exists", d.SnapshotID)
			}
			if p.settings.ForceRollback {
				continue
			}
			all, err := querySnaps(ctx, c, "dataset", d.DiskID)
			if err != nil {
				return err
			}
			var newer []string
			for _, o := range all {
				if o.CreateTxg > mine[0].CreateTxg {
					newer = append(newer, o.ID)
				}
			}
			if len(newer) > 0 {
				return fmt.Errorf("truenas: newer snapshots exist on %s (%s); a rollback would destroy them. Delete them or set force_rollback", d.DiskID, strings.Join(newer, ", "))
			}
		}
		vm, err := getVM(ctx, c, s.VM.ID)
		if err != nil {
			return err
		}
		if vm.State != "STOPPED" {
			// vm.poweroff is the hard stop (no guest shutdown): the disk
			// contents are about to be thrown away anyway.
			if err := c.callJob(ctx, "vm.poweroff", []any{vm.ID}, p.pollInterval); err != nil {
				return err
			}
			if err := p.waitState(ctx, c, vm.ID, "STOPPED", time.Minute); err != nil {
				return err
			}
		}
		for _, d := range s.Disks {
			if err := c.call(ctx, "pool.snapshot.rollback", []any{d.SnapshotID, map[string]any{"recursive": p.settings.ForceRollback}}, nil); err != nil {
				return err
			}
		}
		if s.Extra["power_state"] != "RUNNING" {
			return nil
		}
		if err := c.callJob(ctx, "vm.start", []any{vm.ID, map[string]any{"overcommit": false}}, p.pollInterval); err != nil {
			return err
		}
		if err := p.waitState(ctx, c, vm.ID, "RUNNING", p.startTimeout); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				return fmt.Errorf("truenas: %w (vm %d, waited %s)", ErrStartTimeout, vm.ID, p.startTimeout)
			}
			return err
		}
		return nil
	})
}

func (p *Provider) waitState(ctx context.Context, c *client, id int64, want string, timeout time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return snapshot.Poll(wctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		var st struct {
			State string `json:"state"`
		}
		if err := c.call(ctx, "vm.status", []any{id}, &st); err != nil {
			return false, err
		}
		return st.State == want, nil
	})
}

// ---- Delete ----

// Delete removes each zvol snapshot that still exists.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	return p.with(ctx, func(c *client) error {
		for _, d := range s.Disks {
			found, err := querySnaps(ctx, c, "id", d.SnapshotID)
			if err != nil {
				return err
			}
			if len(found) == 0 {
				continue
			}
			if err := c.callJob(ctx, "pool.snapshot.delete", []any{d.SnapshotID}, p.pollInterval); err != nil && !errNotFound(err) {
				return err
			}
		}
		return nil
	})
}
