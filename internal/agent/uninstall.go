package agent

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// UninstallRequest is what the server asks for with the tunnel's
// "uninstall" op (central removal).
type UninstallRequest struct {
	Purge       bool // also delete identity, config and logs
	KeepAccount bool // keep the service account (its rights are still removed)
}

// UninstallOptions control UninstallService and CleanupService.
type UninstallOptions struct {
	ConfigDir   string
	Purge       bool
	KeepAccount bool
	Warnf       func(format string, args ...any)
}

func (o UninstallOptions) warnf(format string, args ...any) {
	if o.Warnf != nil {
		o.Warnf(format, args...)
	}
}

// SelfUninstallDelay is how long the detached uninstaller waits before it
// starts tearing things down. The agent replies to the server first; the
// delay is there so that reply is flushed through the tunnel before the
// service (and with it the tunnel) is stopped.
const SelfUninstallDelay = 3 * time.Second

// ScheduleSelfUninstall starts a detached process that runs
// `patchwright-agent uninstall` after SelfUninstallDelay, and returns at
// once. It is what Agent.OnUninstall is set to in the real service.
//
// Why a separate process: uninstall stops the service, which ends this
// very process. Work done in-process would be cut off half way. The
// detached child is outside the service's lifetime (systemd-run on Linux,
// a DETACHED_PROCESS on Windows), so it finishes the job after we are gone.
//
// Elevation matters on Linux: the agent runs as the unprivileged
// "patchwright" account. In full sudo mode it elevates with `sudo -n`.
// In restricted mode sudo only allows package tools, so self-removal is
// impossible and we say so; the server then falls back to SSH.
func ScheduleSelfUninstall(configDir string, elev Elevation, req UninstallRequest) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find own executable: %w", err)
	}
	args := []string{"uninstall", "--config-dir", configDir, "--delay", SelfUninstallDelay.String()}
	if req.Purge {
		args = append(args, "--purge")
	}
	if req.KeepAccount {
		args = append(args, "--keep-account")
	}
	return spawnDetached(exe, args, elev, "patchwright-agent-uninstall")
}

// errNeedsRoot is returned when the agent has no way to become root.
var errNeedsRoot = errors.New("this agent cannot elevate for self-removal (restricted sudo mode); remove it over SSH/WinRM or run the cleanup script")
