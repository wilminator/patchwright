//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// InstalledBinary is where install copies the executable.
const InstalledBinary = install.LinuxBinary

// ServiceOptions are the platform-neutral install choices from the command
// line; each OS uses the fields that apply to it.
type ServiceOptions struct {
	ConfigDir string
	RunAs     string // "" = dedicated account
	SudoMode  string // Linux
	GMSA      string // Windows
	Warnf     func(format string, args ...any)
}

// InstallService copies this binary to InstalledBinary, creates the
// "patchwright" account and sudo rules, writes the systemd unit and starts
// it. The heavy lifting (and the reasoning) is in package install.
func InstallService(o ServiceOptions) error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	lo := install.LinuxOptions{ConfigDir: o.ConfigDir, RunAs: o.RunAs, SudoMode: o.SudoMode}
	if o.GMSA != "" {
		return errors.New("--gmsa is Windows-only")
	}
	if err := lo.Validate(); err != nil {
		return err
	}
	prev, err := install.LoadRecord(o.ConfigDir)
	if err != nil {
		return err
	}
	lo.Previous = prev
	if err := copySelf(InstalledBinary); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	_, err = install.InstallLinux(install.OSLinuxHost{Warnf: o.Warnf}, lo)
	return err
}

// UninstallService stops and removes the service, sudo rules, the service
// account (if install created it) and the installed binary.
func UninstallService(configDir string) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root")
	}
	rec, err := install.LoadRecord(configDir)
	if err != nil {
		return err
	}
	if err := install.UninstallLinux(install.OSLinuxHost{}, rec); err != nil {
		return err
	}
	if err := os.Remove(InstalledBinary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RunService runs fn directly; on Linux systemd supervises a plain process.
func RunService(fn func(context.Context) error) (handled bool, err error) {
	return false, nil
}
