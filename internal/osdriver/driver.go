// Package osdriver holds the per-OS knowledge: how to inventory packages,
// find updates, install them, and detect a pending reboot.
package osdriver

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// OSInfo describes a detected operating system.
type OSInfo struct {
	Family  string // "linux" or "windows"
	ID      string // e.g. "ubuntu", "rhel", "amzn", "ol", "sles", "windows"
	Version string // e.g. "22.04", "9.4", "2023", "10.0.20348"
	Name    string // human readable

	// IDLike is os-release's ID_LIKE: a space-separated list of distros
	// this one is derived from, closest first (Rocky says "rhel centos
	// fedora", Linux Mint says "ubuntu debian"). DriverFor falls back to it
	// for distros it does not know by ID, so a RHEL, Debian or SUSE
	// rebuild we have never heard of still gets the right package manager.
	// Empty on Windows.
	IDLike string
	// VariantID is os-release's VARIANT_ID, e.g. "coreos", "silverblue" or
	// "transactional". DriverFor uses it to refuse image-based ("immutable")
	// variants, where dnf/zypper cannot change the read-only root.
	// Empty on Windows and on most Linux servers.
	VariantID string
}

// InstallResult summarizes an install run.
type InstallResult struct {
	Installed      []model.Update `json:"installed"`
	Failed         []model.Update `json:"failed"`
	RebootRequired bool           `json:"reboot_required"`
	Duration       time.Duration  `json:"duration"`
}

// Driver is implemented once per package manager (apt, dnf, yum, zypper,
// windows). Parsing lives in pure functions with fixture tests so OSes we
// cannot run in CI are still covered.
//
// Drivers set transport.Command.Sudo on privileged commands; the transport
// decides whether sudo is actually needed for the connected user.
type Driver interface {
	Name() string
	Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error)
	AvailableUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error)
	Install(ctx context.Context, t transport.Transport, p model.InstallParams) (InstallResult, error)
	RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error)
	Reboot(ctx context.Context, t transport.Transport) error
}

var (
	mu       sync.RWMutex
	registry = map[string]Driver{}
)

// Register adds a driver; each driver file calls it from init().
func Register(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	registry[d.Name()] = d
}

// Get returns a registered driver by name ("apt", "dnf", ...).
func Get(name string) (Driver, bool) {
	mu.RLock()
	defer mu.RUnlock()
	d, ok := registry[name]
	return d, ok
}

// Names lists registered drivers.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
