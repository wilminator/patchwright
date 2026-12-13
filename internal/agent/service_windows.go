//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/wilminator/patchwright/internal/agent/install"
	"github.com/wilminator/patchwright/internal/agentproto"
)

// serviceName must match install.WindowsServiceName; svc.Run uses it.
const serviceName = install.WindowsServiceName

// InstalledBinary is where install copies the executable.
var InstalledBinary = filepath.Join(programFiles(), "Patchwright", "patchwright-agent.exe")

func programFiles() string {
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

// ServiceOptions are the platform-neutral install choices from the command
// line; each OS uses the fields that apply to it.
type ServiceOptions struct {
	ConfigDir string
	RunAs     string // "" = dedicated account, "system" = LocalSystem
	SudoMode  string // Linux
	GMSA      string // DOMAIN\name$
	Warnf     func(format string, args ...any)
}

// InstallService copies the binary, creates the patchwright-svc account
// (or uses LocalSystem / a gMSA), locks down the config directory and
// registers the service. See package install for the details and reasons.
func InstallService(o ServiceOptions) error {
	if o.SudoMode != "" {
		return errors.New("--sudo-mode is Linux-only")
	}
	wo := install.WindowsOptions{Binary: InstalledBinary, ConfigDir: o.ConfigDir, RunAs: o.RunAs, GMSA: o.GMSA}
	if err := wo.Validate(); err != nil {
		return err
	}
	prev, err := install.LoadRecord(o.ConfigDir)
	if err != nil {
		return err
	}
	wo.Previous = prev
	host := install.OSWindowsHost{Warnf: o.Warnf}
	// Remove an existing registration first so the binary can be replaced
	// (Windows locks running executables).
	if err := host.RemoveService(serviceName); err != nil {
		return err
	}
	if err := copySelf(InstalledBinary); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	rec, err := install.InstallWindows(host, wo, install.GeneratePassword)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(o.ConfigDir, install.RecordFile), rec.Marshal(), 0o600)
}

// UninstallService stops and deletes the service, removes the account and
// its rights (if install created them; KeepAccount keeps the account but
// still removes its rights and admin membership) and the installed binary.
// Purge also deletes the config directory (identity and agent.log).
//
// Idempotent and tolerant of a missing or broken install.json, like the
// Linux version; see CleanupService for the record-less case.
func UninstallService(o UninstallOptions) error {
	rec, err := install.LoadRecord(o.ConfigDir)
	if err != nil {
		o.warnf("cannot read the install record (%v); removing the service but keeping any service account. Run `patchwright-agent cleanup` to remove leftovers.", err)
		rec = nil
	}
	return windowsRemove(o, rec)
}

// CleanupService removes a default install without relying on
// install.json: the PatchwrightAgent service, the local patchwright-svc
// account and its rights (if the account exists), the binary and, with
// Purge, the config directory.
func CleanupService(o UninstallOptions) error {
	rec := &install.Record{OS: "windows", RunAs: install.RunAsService, Account: install.WindowsAccount, Created: true}
	return windowsRemove(o, rec)
}

func windowsRemove(o UninstallOptions, rec *install.Record) error {
	if rec != nil && o.KeepAccount && rec.RunAs == install.RunAsService {
		r := *rec
		r.Created = false // keep the user; UninstallWindows then only drops rights + admin membership
		rec = &r
	}
	var errs []error
	if err := install.UninstallWindows(install.OSWindowsHost{Warnf: o.Warnf}, rec); err != nil {
		errs = append(errs, err)
	}
	removeBinary(InstalledBinary)
	_ = os.Remove(InstalledBinary + ".new")
	_ = os.Remove(filepath.Dir(InstalledBinary)) // only succeeds when empty
	if o.Purge {
		if err := os.RemoveAll(o.ConfigDir); err != nil {
			errs = append(errs, err)
		}
		_ = os.Remove(filepath.Dir(o.ConfigDir)) // C:\ProgramData\Patchwright, if empty
	}
	return errors.Join(errs...)
}

// removeBinary removes path, waiting up to 30 s for the stopped service's
// process to exit and release its lock on the file.
//
// If it stays locked, or it is the program we are running from (someone ran
// the installed binary's own `uninstall`), it is moved aside and deleted
// later: see moveAside.
func removeBinary(path string) {
	if isOwnImage(path) {
		deleteLater(moveAside(path))
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := os.Remove(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	deleteLater(moveAside(path))
}

// isOwnImage reports whether path is the executable of this process.
func isOwnImage(path string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	a, err := os.Stat(exe)
	if err != nil {
		return false
	}
	b, err := os.Stat(path)
	return err == nil && os.SameFile(a, b)
}

// moveAside renames a locked executable and returns its new path. Windows
// does not let anyone delete a running .exe, but it does allow renaming it
// within its volume. That frees the install path at once, and a deletion
// that waits for the next reboot then cannot hit an agent that was
// installed again in the meantime.
func moveAside(path string) string {
	name := "patchwright-uninstall-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".exe"
	// The second choice is for a Temp directory on another volume.
	for _, dir := range []string{filepath.Join(systemRoot(), "Temp"), filepath.Dir(path)} {
		to := filepath.Join(dir, name)
		if os.Rename(path, to) == nil {
			return to
		}
	}
	return path
}

// RunService runs fn under the Service Control Manager when the process was
// started as a service, translating Stop/Shutdown into context cancellation.
// It returns handled=false when started from a console, so the caller can
// run fn itself.
func RunService(fn func(context.Context) error) (handled bool, err error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, err
	}
	h := &handler{fn: fn}
	if err := svc.Run(serviceName, h); err != nil {
		return true, err
	}
	return true, h.err
}

type handler struct {
	fn  func(context.Context) error
	err error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.fn(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			h.err = err
			if errors.Is(err, ErrReenrollRequired) {
				// Service-specific exit code 3: the service stops and
				// stays stopped (recovery actions only fire on crashes),
				// and the code shows in `sc query` / the event log.
				return true, agentproto.ExitReenrollRequired
			}
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case h.err = <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}
