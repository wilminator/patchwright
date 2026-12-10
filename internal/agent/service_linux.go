//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Linux service layout. systemd is required; every distro we support
// (docs/architecture.md §4) has used it for years.
const (
	InstalledBinary = "/usr/local/bin/patchwright-agent"
	unitPath        = "/etc/systemd/system/patchwright-agent.service"
	unitName        = "patchwright-agent.service"
)

const unitTemplate = `# Installed by patchwright-agent install. Do not edit; reinstall instead.
[Unit]
Description=Patchwright agent
Documentation=https://github.com/wilminator/patchwright
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=%s run --config-dir %s
Restart=always
RestartSec=5
# The agent runs package managers, so it needs full root. KillMode=process
# lets an in-flight package upgrade survive an agent restart (for example
# when the upgrade replaces the agent itself).
KillMode=process

[Install]
WantedBy=multi-user.target
`

// InstallService copies this binary to InstalledBinary, writes the systemd
// unit and starts it.
func InstallService(configDir string) error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd (systemctl) not found; run `patchwright-agent run` under your own supervisor")
	}
	if err := copySelf(InstalledBinary); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	unit := fmt.Sprintf(unitTemplate, InstalledBinary, configDir)
	if err := writeFileAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", unitName); err != nil {
		return err
	}
	// restart (not start) so a reinstall picks up the new binary/identity.
	return systemctl("restart", unitName)
}

// UninstallService stops and removes the service and the installed binary.
func UninstallService() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root")
	}
	_ = systemctl("disable", "--now", unitName) // fine if it was never installed
	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = systemctl("daemon-reload")
	if err := os.Remove(InstalledBinary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RunService runs fn directly; on Linux systemd supervises a plain process.
func RunService(fn func(context.Context) error) (handled bool, err error) {
	return false, nil
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
