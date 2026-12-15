//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"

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
// account (if install created it and KeepAccount is false) and the
// installed binary. Purge also deletes the identity directory.
//
// It is idempotent and tolerant: every step ignores "already gone", and a
// missing or unreadable install.json does not stop it. Without the record
// we cannot know whether the "patchwright" account was ours, so it is kept
// and a warning points at `patchwright-agent cleanup`, which decides by
// looking at the account itself.
func UninstallService(o UninstallOptions) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root")
	}
	rec, err := install.LoadRecord(o.ConfigDir)
	if err != nil {
		o.warnf("cannot read the install record (%v); removing the service but keeping any service account. Run `patchwright-agent cleanup` to remove leftovers.", err)
		rec = nil
	}
	return linuxRemove(o, rec)
}

// CleanupService removes whatever a default install leaves behind when
// install.json is missing or wrong (an interrupted install, a hand-deleted
// config directory, an agent from an older version). It assumes the
// default names and paths. The "patchwright" account is deleted only when
// it looks like the one install creates: home directory
// /var/lib/patchwright-agent. A same-named account that someone made for
// another purpose is left alone with a warning.
func CleanupService(o UninstallOptions) error {
	if os.Geteuid() != 0 {
		return errors.New("cleanup must run as root")
	}
	rec := &install.Record{OS: "linux", RunAs: install.RunAsRoot, ShimDir: install.LinuxShimDir}
	if u, err := user.Lookup(install.LinuxUser); err == nil {
		if u.HomeDir == install.LinuxStateDir {
			rec = &install.Record{OS: "linux", RunAs: install.RunAsService, Account: install.LinuxUser,
				Created: true, StateDir: install.LinuxStateDir, ShimDir: install.LinuxShimDir}
			// userdel refuses while the account still runs processes (a
			// stray agent started by hand, a stuck sudo shim).
			_ = exec.Command("pkill", "-KILL", "-u", install.LinuxUser).Run()
		} else {
			o.warnf("account %s exists but its home is %s, not %s; it was not created by install, leaving it", install.LinuxUser, u.HomeDir, install.LinuxStateDir)
		}
	}
	return linuxRemove(o, rec)
}

func linuxRemove(o UninstallOptions, rec *install.Record) error {
	if rec != nil && o.KeepAccount {
		r := *rec
		r.Created = false // UninstallLinux deletes only accounts it "created"
		rec = &r
	}
	var errs []error
	if err := install.UninstallLinux(install.OSLinuxHost{Warnf: o.Warnf}, rec); err != nil {
		errs = append(errs, err)
	}
	for _, p := range []string{InstalledBinary, InstalledBinary + ".new", install.LinuxUpdaterBinary} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if o.Purge {
		if err := os.RemoveAll(o.ConfigDir); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RunService runs fn directly; on Linux systemd supervises a plain process.
func RunService(fn func(context.Context) error) (handled bool, err error) {
	return false, nil
}
