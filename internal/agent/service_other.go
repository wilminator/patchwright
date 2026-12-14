//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
)

// InstalledBinary is unused on unsupported platforms.
const InstalledBinary = ""

// ServiceOptions mirrors the Linux/Windows type so the command compiles.
type ServiceOptions struct {
	ConfigDir string
	RunAs     string
	SudoMode  string
	GMSA      string
	Warnf     func(format string, args ...any)
}

var errUnsupported = errors.New("service install is only supported on Linux and Windows")

// CancelPendingUninstall does nothing: there is no service to remove.
func CancelPendingUninstall(func(format string, args ...any)) {}

func InstallService(o ServiceOptions) error                   { return errUnsupported }
func UninstallService(o UninstallOptions) error               { return errUnsupported }
func RunService(fn func(context.Context) error) (bool, error) { return false, nil }

// NewUpdateHost is unsupported off Linux and Windows.
func NewUpdateHost() UpdateHost { return nil }
