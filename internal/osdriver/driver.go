// Package osdriver holds the per-OS knowledge: how to inventory packages,
// find updates, install them, and detect a pending reboot.
package osdriver

import (
	"context"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// OSInfo describes a detected operating system.
type OSInfo struct {
	Family  string // "linux" or "windows"
	ID      string // e.g. "ubuntu", "rhel", "amzn", "ol", "sles", "windows"
	Version string // e.g. "22.04", "9.4", "2023", "10.0.20348"
	Name    string // human readable
}

// Package is one installed package or application.
type Package struct {
	Name, Version, Arch, Source string
}

// Update is one available update.
type Update struct {
	Name, CurrentVersion, NewVersion string
	Severity, Advisory, KB           string
}

// Selection picks which updates to install. Empty means all available.
type Selection struct {
	Names []string
}

// InstallResult summarizes an install run.
type InstallResult struct {
	Installed      []Update
	Failed         []Update
	RebootRequired bool
	Duration       time.Duration
}

// Driver is implemented once per package manager (apt, dnf, yum, zypper,
// windows). Parsing lives in pure functions with fixture tests so OSes we
// cannot run in CI are still covered.
type Driver interface {
	Name() string
	Inventory(ctx context.Context, t transport.Transport) ([]Package, error)
	AvailableUpdates(ctx context.Context, t transport.Transport) ([]Update, error)
	Install(ctx context.Context, t transport.Transport, sel Selection) (InstallResult, error)
	RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error)
	Reboot(ctx context.Context, t transport.Transport) error
}
