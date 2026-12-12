// Package ossnap is the OS-level snapshot provider (kind "os").
//
// The other providers (vmware, nutanix, aws, azure) snapshot a VM from the
// outside through a hypervisor or cloud API. That is impossible for a
// physical machine, and for a VM whose hypervisor Patchwright cannot reach
// or cannot match to the server. This provider instead runs the
// operating system's own snapshot or rollback tools ON the managed server,
// through the same transport (SSH, WinRM or the agent tunnel) that patch
// jobs use.
//
// Not every host can be snapshotted the same way, so each operation first
// detects what the host offers (detect.go) and picks the best method:
//
//	Linux    snapper (btrfs root)   full rollback, revert reboots
//	         lvm (LVM root)         full rollback of the root LV, revert reboots
//	         zfs (ZFS root)         full rollback of the root dataset, revert reboots
//	         (XFS root without LVM: no disk-level method; the package-level
//	         method also keeps a reflink copy of /etc when XFS has reflink=1)
//	         dnf_history (dnf/yum)  package-level only, no reboot
//	         package_versions       package-level only (apt, zypper), best effort
//	Windows  restore_point (client) System Restore; revert reboots
//	         kb_uninstall           uninstall the KBs the job added; best effort
//
// The chosen method is stored in the SnapshotRef (Extra["method"]) so that
// revert and delete use the same method even if the host changed since.
// Every method reports FullRollback and RequiresReboot so the UI and
// deployments can say honestly what protection a server really has: a
// package-level rollback is much weaker than a disk snapshot.
//
// docs/snapshots.md ("OS-level snapshots") has the capability matrix and
// the limitations of every method.
package ossnap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
)

// Kind is the provider kind stored in snapshot_providers.kind.
const Kind = snapshot.KindOS

// Method names one way of protecting a host. Stored in snapshot refs, so
// never rename one.
type Method string

const (
	MethodSnapper         Method = "snapper"
	MethodLVM             Method = "lvm"
	MethodZFS             Method = "zfs"
	MethodDNFHistory      Method = "dnf_history"
	MethodPackageVersions Method = "package_versions"
	MethodRestorePoint    Method = "restore_point"
	MethodKBUninstall     Method = "kb_uninstall"
)

// Connector opens a transport to a managed server. It is the same shape as
// deploy.Connector, so internal/server passes the one adapter to both.
// The returned model.Server tells us the OS family. The caller closes the
// transport.
type Connector interface {
	Connect(ctx context.Context, serverID int64) (transport.Transport, model.Server, error)
}

// Settings are the "os" provider's settings JSON. Every field is optional.
type Settings struct {
	// LVMSnapshotPercent sizes a (thick) LVM snapshot as a percentage of
	// the root LV, capped by the volume group's free space. A classic LVM
	// snapshot stores the old copy of every block written after it was
	// taken; if it fills up it becomes INVALID and can no longer be
	// merged, so size it for the writes a patch run makes. Default 20.
	LVMSnapshotPercent int `json:"lvm_snapshot_percent,omitempty"`
	// LVMMinSizeMB: below this much usable space the LVM method is not
	// offered at all (a tiny snapshot would overflow during the install).
	// Default 1024.
	LVMMinSizeMB int `json:"lvm_min_size_mb,omitempty"`
	// EnableSystemProtection turns System Protection on for the system
	// drive of a Windows client where it is off, so a restore point can be
	// made. It reserves disk space for shadow copies, so it is opt-in.
	EnableSystemProtection bool `json:"enable_system_protection,omitempty"`
	// WindowsVSS also takes a VSS shadow copy of the system drive when the
	// kb_uninstall method is used. It allows file-level recovery by hand;
	// it is NOT a rollback and is never used by Revert.
	WindowsVSS bool `json:"windows_vss,omitempty"`
	// DisablePackageRollback refuses the package-level methods
	// (dnf_history, package_versions, kb_uninstall), so only hosts with
	// a real disk-level method count as protected.
	DisablePackageRollback bool `json:"disable_package_rollback,omitempty"`
	// DisableReflinkBackup stops the copy-on-write copy of /etc that the
	// package-level methods keep on a reflink-enabled XFS root (see
	// reflinkEtc). The copy costs almost no space until files change.
	DisableReflinkBackup bool `json:"disable_reflink_backup,omitempty"`
	// RebootTimeoutMinutes bounds the wait for a host to come back after
	// a revert that reboots. Windows System Restore can take a long time.
	// Default 45.
	RebootTimeoutMinutes int `json:"reboot_timeout_minutes,omitempty"`
}

func (s Settings) withDefaults() Settings {
	if s.LVMSnapshotPercent <= 0 {
		s.LVMSnapshotPercent = 20
	}
	if s.LVMMinSizeMB <= 0 {
		s.LVMMinSizeMB = 1024
	}
	if s.RebootTimeoutMinutes <= 0 {
		s.RebootTimeoutMinutes = 45
	}
	return s
}

// DecodeSettings parses and validates settings JSON (unknown keys rejected).
func DecodeSettings(raw json.RawMessage) (Settings, error) {
	var s Settings
	if err := snapshot.DecodeSettings(raw, &s); err != nil {
		return s, err
	}
	if s.LVMSnapshotPercent < 0 || s.LVMSnapshotPercent > 100 {
		return s, errors.New("settings: lvm_snapshot_percent must be 0-100")
	}
	return s.withDefaults(), nil
}

// Provider implements snapshot.Provider for kind "os".
type Provider struct {
	Settings Settings
	Conn     Connector

	// Sleep and PollMin/PollMax drive the post-reboot wait; tests replace
	// Sleep with a no-op so a "reboot" takes no time.
	Sleep            func(ctx context.Context, d time.Duration) error
	RebootFirstWait  time.Duration    // before the first reconnect attempt (default 30s)
	PollMin, PollMax time.Duration    // reconnect backoff (default 10s .. 60s)
	Now              func() time.Time // nil = time.Now; bounds the reboot wait
	// TaskPoll is how often a Windows scheduled-task result is polled
	// (default 10s).
	TaskPoll time.Duration
}

var _ snapshot.Provider = (*Provider)(nil)

// New builds a provider. conn may be nil (the registry constructor has no
// way to get one): such a provider validates settings but every operation
// fails until internal/server injects a connector with WithConnector.
func New(cfg snapshot.ProviderConfig, conn Connector) (*Provider, error) {
	s, err := DecodeSettings(cfg.Settings)
	if err != nil {
		return nil, err
	}
	return &Provider{Settings: s, Conn: conn}, nil
}

func init() {
	snapshot.Register(Kind, func(cfg snapshot.ProviderConfig, _ []byte) (snapshot.Provider, error) {
		return New(cfg, nil)
	})
}

// WithConnector returns a snapshot.Constructor that builds "os" providers
// with conn and delegates every other kind to next (normally snapshot.New).
// internal/server sets it as snapshot.Service.NewProvider.
//
// Why not a package-level variable set at start-up? Because a Constructor
// only receives the config and secret; injecting the connector here keeps
// the dependency explicit and lets tests build a Service with a fake.
func WithConnector(next snapshot.Constructor, conn Connector) snapshot.Constructor {
	return func(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
		if cfg.Kind == Kind {
			return New(cfg, conn)
		}
		return next(cfg, secret)
	}
}

func (p *Provider) Kind() string { return Kind }

// Test has no remote endpoint or credential to check: every server is
// reached through its own transport. Use the per-server capabilities API.
func (p *Provider) Test(context.Context) error { return nil }

func (p *Provider) connect(ctx context.Context, serverID int64) (transport.Transport, model.Server, error) {
	if p.Conn == nil {
		return nil, model.Server{}, errors.New("os snapshot provider: no connector configured")
	}
	t, srv, err := p.Conn.Connect(ctx, serverID)
	if err != nil {
		return nil, srv, fmt.Errorf("connect to server %d: %w", serverID, err)
	}
	return t, srv, nil
}

// Locate checks that the server can be snapshotted and names the method
// that would be used. The "VM" of an OS-level snapshot is the server
// itself, so its id is the Patchwright server id.
func (p *Provider) Locate(ctx context.Context, tg snapshot.Target) (snapshot.VMRef, error) {
	caps, err := p.Probe(ctx, tg.ServerID)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	if err := forceMethod(&caps, tg.Method); err != nil {
		return snapshot.VMRef{}, err
	}
	if caps.Best == nil {
		return snapshot.VMRef{}, fmt.Errorf("%w: %s", snapshot.ErrUnsupported, strings.Join(caps.Notes, "; "))
	}
	extra := map[string]string{"os_family": caps.OSFamily, "method": string(caps.Best.Method)}
	if tg.Method != "" {
		extra["forced"] = "true" // Snapshot keeps this method instead of the best one
	}
	return snapshot.VMRef{Kind: Kind, ID: strconv.FormatInt(tg.ServerID, 10), Name: tg.Hostname, Extra: extra}, nil
}

// Probe connects and detects capabilities without changing anything.
func (p *Provider) Probe(ctx context.Context, serverID int64) (Capabilities, error) {
	t, srv, err := p.connect(ctx, serverID)
	if err != nil {
		return Capabilities{}, err
	}
	defer t.Close()
	caps, err := p.detect(ctx, t, srv)
	caps.ServerID = serverID
	return caps, err
}

// Snapshot detects the host's best method again (the host may have
// changed since Locate) and creates the snapshot with it.
func (p *Provider) Snapshot(ctx context.Context, vm snapshot.VMRef, name string, _ snapshot.Options) (snapshot.SnapshotRef, error) {
	serverID, err := strconv.ParseInt(vm.ID, 10, 64)
	if err != nil {
		return snapshot.SnapshotRef{}, fmt.Errorf("os snapshot: bad server id %q", vm.ID)
	}
	t, srv, err := p.connect(ctx, serverID)
	if err != nil {
		return snapshot.SnapshotRef{}, err
	}
	defer t.Close()
	caps, err := p.detect(ctx, t, srv)
	if err != nil {
		return snapshot.SnapshotRef{}, err
	}
	if vm.Extra["forced"] == "true" {
		if err := forceMethod(&caps, vm.Extra["method"]); err != nil {
			return snapshot.SnapshotRef{}, err
		}
	}
	if caps.Best == nil {
		return snapshot.SnapshotRef{}, fmt.Errorf("%w: %s", snapshot.ErrUnsupported, strings.Join(caps.Notes, "; "))
	}
	ref := snapshot.SnapshotRef{
		Kind: Kind, VM: vm, Name: name, CreatedAt: time.Now().UTC(),
		Extra: map[string]string{
			"method":          string(caps.Best.Method),
			"os_family":       caps.OSFamily,
			"full_rollback":   strconv.FormatBool(caps.Best.FullRollback),
			"requires_reboot": strconv.FormatBool(caps.Best.RequiresReboot),
		},
	}
	switch caps.OSFamily {
	case "windows":
		err = p.winCreate(ctx, t, caps, &ref)
	default:
		err = p.linuxCreate(ctx, t, caps, &ref)
	}
	return ref, err
}

// forceMethod makes the named method the one to use (a snapshot policy
// that picks a method). An empty name keeps the best method. A method the
// host does not offer fails with ErrUnsupported and says why, instead of
// silently using another one.
func forceMethod(caps *Capabilities, name string) error {
	if name == "" {
		return nil
	}
	for i := range caps.Methods {
		if string(caps.Methods[i].Method) == name {
			caps.Best = &caps.Methods[i]
			return nil
		}
	}
	return fmt.Errorf("%w: the policy asks for method %q, which this server does not offer (%s)",
		snapshot.ErrUnsupported, name, strings.Join(caps.Notes, "; "))
}

// method reads the method a ref was taken with.
func method(ref snapshot.SnapshotRef) Method { return Method(ref.Extra["method"]) }

func refServerID(ref snapshot.SnapshotRef) (int64, error) {
	id, err := strconv.ParseInt(ref.VM.ID, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("os snapshot: bad server id %q", ref.VM.ID)
	}
	return id, nil
}

// Revert rolls the host back with the method recorded in the ref. Methods
// that need a restart trigger it and wait until the host is back with a
// new boot id, so the caller (the deployment orchestrator) only continues
// once the server is up again.
func (p *Provider) Revert(ctx context.Context, ref snapshot.SnapshotRef) error {
	serverID, err := refServerID(ref)
	if err != nil {
		return err
	}
	t, srv, err := p.connect(ctx, serverID)
	if err != nil {
		return err
	}
	family := ref.Extra["os_family"]
	if family == "" {
		family = srv.OSFamily
	}
	before, err := bootID(ctx, t, family)
	if err != nil {
		t.Close()
		return fmt.Errorf("read boot id: %w", err)
	}
	var plan revertPlan
	if family == "windows" {
		plan, err = p.winRevert(ctx, t, ref)
	} else {
		plan, err = p.linuxRevert(ctx, t, ref)
	}
	if err == nil && plan.reboot && !plan.selfReboots {
		err = issueReboot(ctx, t, family)
	}
	t.Close()
	if err != nil || !plan.reboot {
		return err
	}
	if err := p.waitReboot(ctx, serverID, family, before, plan.stillUp); err != nil {
		return err
	}
	if plan.verify == nil {
		return nil
	}
	t2, _, err := p.connect(ctx, serverID)
	if err != nil {
		return err
	}
	defer t2.Close()
	return plan.verify(ctx, t2)
}

// revertPlan is what a method's revert step asks Revert to do next.
type revertPlan struct {
	reboot      bool // the change only takes effect after a restart
	selfReboots bool // the revert command restarts the host itself
	// stillUp runs while the host is still on its old boot (optional);
	// an error stops the wait. See waitReboot.
	stillUp func(ctx context.Context, t transport.Transport) error
	// verify runs after the host is back (optional).
	verify func(ctx context.Context, t transport.Transport) error
}

// Delete removes the snapshot from the host. Methods with nothing stored
// on the host (dnf_history without an /etc copy, kb_uninstall, restore
// points, which Windows ages out itself) only clean up what Patchwright created. A server that
// can no longer be reached makes Delete fail, so the record stays and the
// pruner retries; an admin can delete the server's records by hand.
func (p *Provider) Delete(ctx context.Context, ref snapshot.SnapshotRef) error {
	switch method(ref) {
	case MethodRestorePoint:
		return nil // nothing Patchwright stored on the host
	case MethodDNFHistory:
		if ref.Extra["etc_copy"] == "" {
			return nil // nothing stored on the host
		}
	case MethodKBUninstall:
		if ref.Extra["vss_shadow_id"] == "" {
			return nil
		}
	}
	serverID, err := refServerID(ref)
	if err != nil {
		return err
	}
	t, _, err := p.connect(ctx, serverID)
	if err != nil {
		return err
	}
	defer t.Close()
	if ref.Extra["os_family"] == "windows" {
		return p.winDelete(ctx, t, ref)
	}
	return p.linuxDelete(ctx, t, ref)
}

func (p *Provider) sleep(ctx context.Context, d time.Duration) error {
	if p.Sleep != nil {
		return p.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var _ snapshot.Protector = (*Provider)(nil)

// Protection says what Snapshot would give the host: a full rollback
// (snapper, LVM, ZFS, restore point), a package-level one, or nothing. It
// probes the host and changes nothing. A target whose method the host does
// not offer, or a host with no usable method, is "none", not an error:
// that is what the deployment's snapshot step would conclude too.
func (p *Provider) Protection(ctx context.Context, tg snapshot.Target) (snapshot.Protection, error) {
	caps, err := p.Probe(ctx, tg.ServerID)
	if err != nil {
		return snapshot.Protection{}, err
	}
	if err := forceMethod(&caps, tg.Method); err != nil {
		return snapshot.Protection{Level: snapshot.LevelNone, Detail: err.Error()}, nil
	}
	if caps.Best == nil {
		return snapshot.Protection{Level: snapshot.LevelNone, Detail: strings.Join(caps.Notes, "; ")}, nil
	}
	level := snapshot.LevelPackage
	if caps.Best.FullRollback {
		level = snapshot.LevelFull
	}
	return snapshot.Protection{Level: level, Method: string(caps.Best.Method), Detail: caps.Best.Detail}, nil
}
