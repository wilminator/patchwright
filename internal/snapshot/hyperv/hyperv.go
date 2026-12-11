// Package hyperv snapshots VMs on Microsoft Hyper-V (Windows Server
// 2012 R2 and later, and client Hyper-V on Windows 10/11 Pro/Enterprise)
// using Hyper-V checkpoints.
//
// # How it talks to Hyper-V
//
// Unlike vCenter or Prism, Hyper-V has no REST API. It is managed with the
// Hyper-V PowerShell module (Get-VM, Checkpoint-VM, Restore-VMSnapshot,
// ...) running on the Hyper-V host itself. So this provider runs small
// PowerShell scripts (scripts/*.ps1) on the host through a normal
// Patchwright transport, in one of two ways:
//
//   - host_server_id (recommended): the Hyper-V host is itself a server
//     managed by Patchwright. Its own transport list and credential are
//     used, including the agent tunnel, so no extra credentials are stored
//     and no WinRM port needs to be reachable from Patchwright. The server
//     process injects how to open that transport with SetConnector.
//   - address (+ port, use_http, insecure) with a {"username","password"}
//     secret: a direct WinRM connection, for hosts Patchwright does not
//     manage.
//
// # Checkpoint types
//
// Since Windows Server 2016 / Windows 10 a VM has a checkpoint type:
// "Production" (the default: the guest's VSS writers, or fsfreeze on Linux,
// make it application-consistent; falls back to Standard if the guest
// cannot), "ProductionOnly" (fails instead of falling back) or "Standard"
// (saves memory and device state as well, like a vSphere memory snapshot).
// By default the VM's own setting is used. checkpoint_type "standard" or
// "production" forces Standard or ProductionOnly for Patchwright's
// checkpoint by changing the VM setting for that one checkpoint.
//
// Applying a production checkpoint leaves the VM off; a standard one taken
// while running restores to "Saved". Revert therefore records whether the
// VM was running at snapshot time, starts it again, and waits until the
// guest's heartbeat integration service reports OK, so the patch
// orchestrator's next step sees a booted machine.
//
// # Settings
//
//	{"host_server_id": 12,          // OR the direct WinRM fields below
//	 "address": "hv01.corp.example", "port": 5986, "use_http": false, "insecure": false,
//	 "checkpoint_type": "",         // "" (VM setting) | "standard" | "production"
//	 "heartbeat_timeout_seconds": 300,
//	 "skip_heartbeat": false}
//
// Secret JSON (direct WinRM only): {"username": "HV01\\svc-pw", "password": "..."}
//
// The account needs to be in the host's local "Hyper-V Administrators" (or
// "Administrators") group; for WinRM it also needs "Remote Management
// Users" unless it is an administrator. The Patchwright agent's service
// account is a local administrator, so the agent works out of the box.
//
// # Failover clusters
//
// Not supported: a clustered VM can live-migrate to another node, and the
// scripts only see VMs on the host they run on. Managing another node
// from inside a remote session hits the Kerberos "double hop" (credentials
// cannot be forwarded without CredSSP or constrained delegation), so the
// cheap "-ComputerName <owner node>" approach does not work reliably. Point
// one provider at each node and expect Locate to fail while a VM is on a
// different node.
package hyperv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/winrm"
)

// Kind is the provider kind stored in the database. Never rename it.
// (It is defined here rather than next to snapshot.KindVMware so this
// provider stays self-contained.)
const Kind = "hyperv"

func init() { snapshot.Register(Kind, New) }

// Defaults for the waits. Variables so tests can shorten them.
var (
	defaultPollInterval     = 5 * time.Second
	defaultHeartbeatTimeout = 5 * time.Minute
	// defaultMergeWait bounds how long Delete waits for the checkpoint's
	// disk to be merged back. The merge continues in the background
	// after that, so giving up is harmless; waiting a while just avoids
	// starting the next checkpoint while the host is still busy merging.
	defaultMergeWait = 10 * time.Minute
)

// ErrHeartbeatTimeout means a revert succeeded and the VM was started, but
// the guest did not report a healthy heartbeat in time. The disks are
// back at the checkpoint; a human should look at the console.
var ErrHeartbeatTimeout = errors.New("guest heartbeat not ok after revert")

// Settings is the provider's settings JSON (see the package comment).
type Settings struct {
	HostServerID int64  `json:"host_server_id,omitempty"`
	Address      string `json:"address,omitempty"`
	Port         int    `json:"port,omitempty"`
	// UseHTTP selects plain HTTP (5985). The zero value is HTTPS, so a
	// forgotten field fails safe, the same rule as the WinRM transport.
	UseHTTP  bool `json:"use_http,omitempty"`
	Insecure bool `json:"insecure,omitempty"`
	// CheckpointType: "" respects the VM's setting, "standard" or
	// "production" (= ProductionOnly) forces one.
	CheckpointType          string `json:"checkpoint_type,omitempty"`
	HeartbeatTimeoutSeconds int    `json:"heartbeat_timeout_seconds,omitempty"`
	SkipHeartbeat           bool   `json:"skip_heartbeat,omitempty"`
}

// Secret is the provider's secret JSON, used only for direct WinRM.
type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Connector opens a transport to a Patchwright-managed server, using its
// configured transports and credential (agent, WinRM or SSH).
type Connector func(ctx context.Context, serverID int64) (transport.Transport, error)

var (
	connMu    sync.RWMutex
	connector Connector
)

// SetConnector installs the function used for host_server_id. The server
// binary calls it once at startup. It is a package-level hook because
// snapshot.Constructor only receives a config and a secret: the provider
// registry has no place for runtime dependencies, and widening that
// signature would touch every provider.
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

// Provider implements snapshot.Provider for Hyper-V.
type Provider struct {
	settings Settings
	// dial opens the transport to the Hyper-V host. Every operation opens
	// its own and closes it, like the vmware provider logs in and out.
	dial func(ctx context.Context) (transport.Transport, error)

	pollInterval     time.Duration
	heartbeatTimeout time.Duration
	mergeWait        time.Duration
}

// New validates the config and returns a Provider. It does not connect.
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	p, err := Open(cfg, secret)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// Open is New with the concrete type, for the Hyper-V import source,
// which needs ListVMs.
func Open(cfg snapshot.ProviderConfig, secret []byte) (*Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	p := &Provider{settings: s, pollInterval: defaultPollInterval, heartbeatTimeout: defaultHeartbeatTimeout, mergeWait: defaultMergeWait}
	if s.HeartbeatTimeoutSeconds < 0 {
		return nil, errors.New("hyperv: heartbeat_timeout_seconds must be >= 0")
	}
	if s.HeartbeatTimeoutSeconds > 0 {
		p.heartbeatTimeout = time.Duration(s.HeartbeatTimeoutSeconds) * time.Second
	}
	switch strings.ToLower(s.CheckpointType) {
	case "":
	case "standard":
		p.settings.CheckpointType = "Standard"
	case "production":
		// ProductionOnly: if the admin asks for application-consistent,
		// failing beats silently getting a Standard checkpoint.
		p.settings.CheckpointType = "ProductionOnly"
	default:
		return nil, fmt.Errorf("hyperv: checkpoint_type %q must be \"\", \"standard\" or \"production\"", s.CheckpointType)
	}

	switch {
	case s.HostServerID != 0 && s.Address != "":
		return nil, errors.New("hyperv: set either host_server_id or address, not both")
	case s.HostServerID != 0:
		// The secret is ignored: the managed server's own credential is
		// used. Not an error, so switching an existing provider from
		// direct WinRM to host_server_id does not also require clearing
		// the secret.
		id := s.HostServerID
		p.dial = func(ctx context.Context) (transport.Transport, error) {
			c := currentConnector()
			if c == nil {
				return nil, errors.New("hyperv: host_server_id needs the server connector, which this process does not have")
			}
			t, err := c(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("hyperv: connect to host server %d: %w", id, err)
			}
			return t, nil
		}
	case s.Address != "":
		var sec Secret
		if err := snapshot.DecodeSecret(secret, &sec); err != nil {
			return nil, err
		}
		if sec.Username == "" || sec.Password == "" {
			return nil, errors.New("hyperv: direct WinRM (address) needs a secret with username and password")
		}
		wc := winrm.Config{Address: s.Address, Port: s.Port, UseHTTP: s.UseHTTP, Insecure: s.Insecure,
			Username: sec.Username, Password: sec.Password}
		p.dial = func(ctx context.Context) (transport.Transport, error) {
			c, err := winrm.Dial(ctx, wc)
			if err != nil {
				return nil, fmt.Errorf("hyperv: %w", err)
			}
			return c, nil
		}
	default:
		return nil, errors.New("hyperv: settings need host_server_id (a managed server that is the Hyper-V host) or address (direct WinRM)")
	}
	return p, nil
}

// Kind returns "hyperv".
func (p *Provider) Kind() string { return Kind }

// with opens a transport to the host, runs fn, and closes it.
func (p *Provider) with(ctx context.Context, fn func(t transport.Transport) error) error {
	t, err := p.dial(ctx)
	if err != nil {
		return err
	}
	defer t.Close()
	return fn(t)
}

// ---- Test ----

type testResult struct {
	Module      bool   `json:"module"`
	Host        string `json:"host"`
	User        string `json:"user"`
	Admin       bool   `json:"admin"`
	HyperVAdmin bool   `json:"hyperVAdmin"`
	System      bool   `json:"system"`
	VMCount     int    `json:"vmCount"`
}

// Test checks that the host is reachable, has the Hyper-V module, and that
// the account may use it. The group check matters because Get-VM run by an
// unprivileged account quietly returns no VMs instead of failing.
func (p *Provider) Test(ctx context.Context) error {
	return p.with(ctx, func(t transport.Transport) error {
		var r testResult
		if _, err := runScript(ctx, t, "test", nil, &r); err != nil {
			return err
		}
		if !r.Module {
			return fmt.Errorf("hyperv: %s has no Hyper-V PowerShell module (enable Hyper-V, or the \"Hyper-V Module for Windows PowerShell\" feature)", r.Host)
		}
		if !r.Admin && !r.HyperVAdmin && !r.System {
			return fmt.Errorf("hyperv: account %s on %s is not in \"Hyper-V Administrators\" or \"Administrators\"", r.User, r.Host)
		}
		return nil
	})
}

// ---- Locate ----

// VM is one virtual machine as the host reports it.
type VM struct {
	ID     string   // VMId, a GUID (lower case); survives live migration
	Name   string   // Hyper-V name (not necessarily unique on a host)
	State  string   // Running, Off, Saved, Paused, ...
	IPs    []string // guest addresses, from integration services
	FQDN   string   // guest FQDN from KVP data exchange, "" if unknown
	OSName string   // guest OS name from KVP, "" if unknown
	Host   string   // Hyper-V host name
}

type listResult struct {
	Host string         `json:"host"`
	VMs  psList[wireVM] `json:"vms"`
}

type wireVM struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	State        string         `json:"state"`
	IPs          psList[string] `json:"ips"`
	FQDN         string         `json:"fqdn"`
	OSName       string         `json:"osName"`
	ComputerName string         `json:"computerName"`
}

// ListVMs returns every VM on the host.
func (p *Provider) ListVMs(ctx context.Context) ([]VM, error) {
	var out []VM
	err := p.with(ctx, func(t transport.Transport) error {
		var r listResult
		if _, err := runScript(ctx, t, "list", nil, &r); err != nil {
			return err
		}
		for _, w := range r.VMs {
			host := w.ComputerName
			if host == "" {
				host = r.Host
			}
			out = append(out, VM{ID: strings.ToLower(w.ID), Name: w.Name, State: w.State, IPs: []string(w.IPs),
				FQDN: w.FQDN, OSName: w.OSName, Host: host})
		}
		return nil
	})
	return out, err
}

// Locate finds the VM. Order: explicit VMId (vm_id), explicit name
// (vm_name); otherwise the server's address against guest IPs, then its
// hostname against the guest FQDN (KVP), then against the VM name. The IP
// and FQDN need integration services running in the guest.
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	vms, err := p.ListVMs(ctx)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var match []VM
	switch {
	case t.VMID != "":
		id := normalizeID(t.VMID)
		match = filter(vms, func(vm VM) bool { return vm.ID == id })
	case t.VMName != "":
		// Hyper-V allows two VMs with the same name; that is reported as
		// ambiguous below, and the admin sets vm_id instead.
		match = filter(vms, func(vm VM) bool { return strings.EqualFold(vm.Name, t.VMName) })
	default:
		match = guess(vms, t)
	}
	switch len(match) {
	case 0:
		return snapshot.VMRef{}, fmt.Errorf("hyperv: %w for server %q (%s)", snapshot.ErrVMNotFound, t.Hostname, t.Address)
	case 1:
		vm := match[0]
		return snapshot.VMRef{Kind: Kind, ID: vm.ID, Name: vm.Name, Extra: map[string]string{"host": vm.Host}}, nil
	default:
		names := make([]string, len(match))
		for i, m := range match {
			names[i] = m.Name + " (" + m.ID + ")"
		}
		return snapshot.VMRef{}, fmt.Errorf("hyperv: %w: %s", snapshot.ErrAmbiguous, strings.Join(names, ", "))
	}
}

// normalizeID accepts a VMId as Hyper-V shows it in any of its usual
// spellings ("{GUID}", upper case) and returns the lower-case bare form.
func normalizeID(s string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(s), "{}"))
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
	if m := filter(vms, func(vm VM) bool { return vm.FQDN != "" && matchesHost(vm.FQDN, names) }); len(m) > 0 {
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

// hostNames returns the lower-cased names a server is known by (its name
// and, if it is not an IP, its address).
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

// matchesHost compares names, letting a short name match an FQDN with the
// same first label ("web1" matches "web1.corp.example.com") but not two
// different FQDNs that merely share a first label.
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

// ---- Snapshot ----

type snapshotResult struct {
	SnapshotID     string `json:"snapshotId"`
	Name           string `json:"name"`
	State          string `json:"state"`
	CheckpointType string `json:"checkpointType"`
	Created        string `json:"created"`
}

// Snapshot takes a checkpoint named name. Options.Quiesce is not used:
// application consistency is what a Production checkpoint gives, chosen by
// the VM's checkpoint type or the checkpoint_type setting.
func (p *Provider) Snapshot(ctx context.Context, vm snapshot.VMRef, name string, _ snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: Kind, VM: vm, Name: name, Extra: map[string]string{}}
	err := p.with(ctx, func(t transport.Transport) error {
		var r snapshotResult
		env, err := runScript(ctx, t, "snapshot", map[string]any{
			"vmId": vm.ID, "name": name, "checkpointType": p.settings.CheckpointType,
		}, &r)
		if err != nil {
			return err
		}
		if env.NotFound != "" {
			return fmt.Errorf("hyperv: %w: %s (%s)", snapshot.ErrVMNotFound, vm.Name, vm.ID)
		}
		if r.SnapshotID == "" {
			return errors.New("hyperv: Checkpoint-VM returned no checkpoint")
		}
		out.ID = r.SnapshotID
		if r.Name != "" {
			out.Name = r.Name
		}
		out.CreatedAt = time.Now().UTC()
		if ts, err := time.Parse(time.RFC3339Nano, r.Created); err == nil {
			out.CreatedAt = ts.UTC()
		}
		// Whether Revert must start the VM again.
		out.Extra["power_state"] = r.State
		if r.CheckpointType != "" {
			out.Extra["checkpoint_type"] = r.CheckpointType
		}
		return nil
	})
	return out, err
}

// ---- Revert ----

type statusResult struct {
	ID                string         `json:"id"`
	State             string         `json:"state"`
	Heartbeat         string         `json:"heartbeat"`
	OperationalStatus psList[string] `json:"operationalStatus"`
	CheckpointExists  bool           `json:"checkpointExists"`
	Started           bool           `json:"started"`
}

// heartbeatOK reports whether the guest is up as far as Hyper-V can tell.
// "Ok..." means the heartbeat integration service answers. An empty value
// or "Disabled" means the service is off or absent, so there is nothing
// to wait for: a running VM is the best we will get.
func heartbeatOK(hb string) bool {
	return strings.HasPrefix(hb, "Ok") || hb == "" || hb == "Disabled"
}

// Revert applies the checkpoint. If the VM was running when the
// checkpoint was taken, it is started again and Revert waits for the guest
// heartbeat (unless skip_heartbeat), returning ErrHeartbeatTimeout if it
// does not come.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	start := s.Extra["power_state"] == "Running"
	return p.with(ctx, func(t transport.Transport) error {
		var r statusResult
		env, err := runScript(ctx, t, "revert", map[string]any{"vmId": s.VM.ID, "snapshotId": s.ID, "start": start}, &r)
		if err != nil {
			return err
		}
		if env.NotFound != "" {
			return fmt.Errorf("hyperv: revert: %s not found (vm %s, checkpoint %s)", env.NotFound, s.VM.ID, s.ID)
		}
		if !start || p.settings.SkipHeartbeat {
			return nil
		}
		return p.waitHeartbeat(ctx, t, s.VM)
	})
}

// waitHeartbeat polls until the VM is Running with a healthy heartbeat.
func (p *Provider) waitHeartbeat(ctx context.Context, t transport.Transport, vm snapshot.VMRef) error {
	wctx, cancel := context.WithTimeout(ctx, p.heartbeatTimeout)
	defer cancel()
	last := ""
	err := snapshot.Poll(wctx, p.pollInterval, func(c context.Context) (bool, error) {
		var r statusResult
		env, err := runScript(c, t, "status", map[string]any{"vmId": vm.ID}, &r)
		if err != nil {
			return false, err
		}
		if env.NotFound != "" {
			return false, fmt.Errorf("hyperv: vm %s disappeared after revert", vm.ID)
		}
		last = r.State + "/" + r.Heartbeat
		return r.State == "Running" && heartbeatOK(r.Heartbeat), nil
	})
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("hyperv: %w within %s (last state/heartbeat: %s); the disks were reverted", ErrHeartbeatTimeout, p.heartbeatTimeout, last)
	}
	return err
}

// ---- Delete ----

// Delete removes the checkpoint. A checkpoint (or VM) that is already gone
// counts as deleted. Hyper-V merges the checkpoint's differencing disk
// back into its parent in the background; Delete waits for that merge for
// up to defaultMergeWait and then returns anyway, because the merge
// finishes on its own.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	return p.with(ctx, func(t transport.Transport) error {
		var r statusResult
		env, err := runScript(ctx, t, "delete", map[string]any{"vmId": s.VM.ID, "snapshotId": s.ID}, &r)
		if err != nil {
			return err
		}
		if env.NotFound != "" {
			return nil
		}
		wctx, cancel := context.WithTimeout(ctx, p.mergeWait)
		defer cancel()
		err = snapshot.Poll(wctx, p.pollInterval, func(c context.Context) (bool, error) {
			var r statusResult
			env, err := runScript(c, t, "status", map[string]any{"vmId": s.VM.ID, "snapshotId": s.ID}, &r)
			if err != nil {
				return false, err
			}
			return env.NotFound != "" || !r.CheckpointExists && !merging(r.OperationalStatus), nil
		})
		if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return nil // still merging; that completes on its own
		}
		return err
	})
}

// merging reports whether Hyper-V is merging differencing disks.
func merging(ops []string) bool {
	for _, o := range ops {
		if o == "MergingDisks" {
			return true
		}
	}
	return false
}
