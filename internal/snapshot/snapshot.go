// Package snapshot takes a point-in-time copy of a server's virtual machine
// before patching so a bad patch can be undone by reverting the VM
// (docs/architecture.md §5, docs/snapshots.md).
//
// The package is split in three layers:
//
//   - Provider (this file): a small interface every hypervisor or cloud
//     implements. Implementations live in subpackages (vmware, nutanix, aws,
//     azure) and register themselves with Register so this package does not
//     import every vendor SDK.
//   - Store (store.go): Postgres tables for provider configs, per-server
//     targets and the record of snapshots taken.
//   - Service (service.go) and Routes (http.go): the glue the REST API and
//     the Phase 2 patch orchestrator call.
package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Provider kinds. They are stored in the database, so never rename one.
const (
	KindVMware  = "vmware"
	KindNutanix = "nutanix"
	KindAWS     = "aws"
	KindAzure   = "azure"
	// KindOS is the OS-level provider (internal/snapshot/ossnap). It needs
	// no hypervisor: it runs snapshot tools (snapper, LVM, ZFS, System
	// Restore, ...) on the managed server itself through its transport.
	// It is the fallback for physical machines and for VMs no configured
	// hypervisor can identify.
	KindOS = "os"
)

// Sentinel errors. Providers wrap them so callers can use errors.Is.
var (
	// ErrVMNotFound means Locate found no VM for the target.
	ErrVMNotFound = errors.New("vm not found")
	// ErrAmbiguous means Locate found more than one VM and refuses to
	// guess: snapshotting or reverting the wrong VM is far worse than
	// failing, so the admin must set an explicit id on the target.
	ErrAmbiguous = errors.New("more than one vm matches")
	// ErrUnknownKind means no provider is registered for a kind. Usually
	// the binary forgot to import internal/snapshot/all.
	ErrUnknownKind = errors.New("unknown snapshot provider kind")
	// ErrUnsupported means the provider cannot snapshot this server at
	// all, e.g. the OS-level provider found no snapshot method on the
	// host. The orchestrator treats it like "no target" (see
	// deploy.DeploymentPlan.SnapshotRequired).
	ErrUnsupported = errors.New("no snapshot method available for this server")
)

// Provider is one hypervisor or cloud account that can snapshot VMs.
//
// A Provider value is built from a ProviderConfig plus its decrypted secret
// for one operation (or a short batch of them) and then thrown away, so
// implementations may open connections lazily and need not be long-lived.
// All methods must honour ctx cancellation: reverts can take many minutes.
type Provider interface {
	// Kind returns the provider kind constant (KindVMware, ...).
	Kind() string
	// Locate finds the VM that backs a server. Explicit ids on the target
	// win; otherwise providers match on address/hostname and must return
	// ErrAmbiguous rather than guess when several VMs match.
	Locate(ctx context.Context, t Target) (VMRef, error)
	// Snapshot takes a disk-only, crash-consistent (or quiesced, where
	// supported) snapshot. It returns once the point in time is captured;
	// on clouds the copy may still be uploading in the background.
	Snapshot(ctx context.Context, vm VMRef, name string, opts Options) (SnapshotRef, error)
	// Revert puts the VM's disks back to the snapshot. On clouds this is
	// several API calls (see docs/snapshots.md) and can take a while.
	Revert(ctx context.Context, snap SnapshotRef) error
	// Delete removes the snapshot. Deleting an already-deleted snapshot
	// is not an error, so retries and the pruner are idempotent.
	Delete(ctx context.Context, snap SnapshotRef) error
	// Test checks the endpoint and credentials with a cheap read call.
	Test(ctx context.Context) error
}

// Target identifies the VM behind a model.Server. Hostname and Address come
// from the server record; the explicit fields come from the admin-managed
// server_snapshot_targets row. Each field's meaning depends on the
// provider kind, so we keep a few generic fields instead of one column per
// vendor:
//
//	VMID          vSphere MoRef ("vm-42"), Nutanix VM extId, AWS instance id,
//	              Azure VM resource id
//	VMName        vSphere inventory name, AWS Name tag, Azure VM name
//	InstanceUUID  vSphere instance UUID (config.instanceUuid)
//	Region        AWS region (overrides the provider default)
//	ResourceGroup Azure resource group for VMName
type Target struct {
	ServerID      int64  `json:"server_id"`
	Hostname      string `json:"hostname"` // model.Server.Name
	Address       string `json:"address"`  // model.Server.Address (IP or DNS name)
	VMID          string `json:"vm_id,omitempty"`
	VMName        string `json:"vm_name,omitempty"`
	InstanceUUID  string `json:"instance_uuid,omitempty"`
	Region        string `json:"region,omitempty"`
	ResourceGroup string `json:"resource_group,omitempty"`
	// Method forces an OS-level method (policy mode "os"); other providers
	// ignore it.
	Method string `json:"method,omitempty"`
}

// VMRef is a located VM. It is JSON so it can be stored with a snapshot
// record and used later without locating the VM again (the server's IP
// may have changed by then; the VM id has not).
type VMRef struct {
	Kind   string            `json:"kind"`
	ID     string            `json:"id"`
	Name   string            `json:"name,omitempty"`
	Region string            `json:"region,omitempty"`
	Extra  map[string]string `json:"extra,omitempty"`
}

// DiskSnapshot is one per-disk snapshot. Clouds snapshot disks, not VMs,
// so a VM snapshot there is a set of these. Hypervisors leave it empty.
type DiskSnapshot struct {
	DiskID     string `json:"disk_id"`          // EBS volume id / Azure managed disk id
	SnapshotID string `json:"snapshot_id"`      // EBS snapshot id / Azure snapshot id
	Device     string `json:"device,omitempty"` // AWS device name, e.g. /dev/xvda
	Lun        *int32 `json:"lun,omitempty"`    // Azure data disk LUN; nil for the OS disk
	Root       bool   `json:"root,omitempty"`   // boot / OS disk
}

// SnapshotRef is everything needed to revert or delete a snapshot later.
type SnapshotRef struct {
	Kind      string            `json:"kind"`
	VM        VMRef             `json:"vm"`
	ID        string            `json:"id"` // provider's id: vSphere snapshot MoRef, Nutanix recovery point extId, ...
	Name      string            `json:"name"`
	CreatedAt time.Time         `json:"created_at"`
	Disks     []DiskSnapshot    `json:"disks,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
}

// Options tune a snapshot. Memory snapshots are not offered: they are slow,
// large, and pointless before a patch that reboots anyway.
type Options struct {
	// Quiesce asks guest tools to flush file systems first (vSphere) or
	// requests an application-consistent recovery point (Nutanix). Clouds
	// ignore it: EBS and Azure disk snapshots are crash-consistent.
	Quiesce     bool              `json:"quiesce"`
	Description string            `json:"description,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"` // cloud resource tags
}

// ProviderConfig is one configured provider (a vCenter, a Prism Central,
// an AWS account, an Azure subscription).
//
// Settings is kind-specific JSON (documented in docs/snapshots.md and on
// each subpackage's Settings type). The secret is not part of this struct:
// it is sealed by the vault and stored next to the row, and handed to New
// only when a provider is actually built.
type ProviderConfig struct {
	ID       int64           `json:"id"`
	Name     string          `json:"name"`
	Kind     string          `json:"kind"`
	Settings json.RawMessage `json:"settings"`
	// RetentionHours: snapshots older than this are deleted by the pruner.
	// 0 keeps them until deleted by hand. Kept as a column rather than in
	// Settings so the pruner can select expired snapshots in SQL.
	RetentionHours int       `json:"retention_hours"`
	HasSecret      bool      `json:"has_secret"` // read-only: a secret is stored
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Constructor builds a Provider from a config and the decrypted secret
// (kind-specific JSON, may be empty when the provider uses ambient
// credentials such as an AWS instance role).
type Constructor func(cfg ProviderConfig, secret []byte) (Provider, error)

var (
	regMu    sync.RWMutex
	registry = map[string]Constructor{}
)

// Register makes a provider kind available to New. Subpackages call it from
// init(); import internal/snapshot/all to get every kind.
func Register(kind string, c Constructor) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[kind] = c
}

// Kinds lists the registered kinds, sorted.
func Kinds() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// New builds a Provider for cfg using the registered constructor.
func New(cfg ProviderConfig, secret []byte) (Provider, error) {
	regMu.RLock()
	c, ok := registry[cfg.Kind]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, cfg.Kind)
	}
	return c(cfg, secret)
}

// Poll calls check every interval until it reports done, returns an error,
// or ctx ends. Hypervisor and cloud APIs are asynchronous (tasks, pending
// snapshots), so every provider needs this loop; keeping one copy here
// means they all handle cancellation the same way.
func Poll(ctx context.Context, interval time.Duration, check func(ctx context.Context) (done bool, err error)) error {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		done, err := check(ctx)
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// DecodeSettings unmarshals a provider's Settings, treating empty as {}.
// Unknown fields are rejected so a typo ("regoin") is caught when the
// admin saves the provider instead of silently ignored.
func DecodeSettings(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	return nil
}

// DecodeSecret unmarshals a provider secret, treating empty as {}.
func DecodeSecret(raw []byte, v any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("secret: invalid JSON") // never echo secret contents
	}
	return nil
}
