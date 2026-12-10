//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
)

// InstalledBinary is unused on unsupported platforms.
const InstalledBinary = ""

var errUnsupported = errors.New("service install is only supported on Linux and Windows")

func InstallService(configDir string) error { return errUnsupported }
func UninstallService() error               { return errUnsupported }

func RunService(fn func(context.Context) error) (bool, error) { return false, nil }
