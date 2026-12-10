//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/wilminator/patchwright/internal/agent/install"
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
// its rights (if install created them) and the installed binary.
func UninstallService(configDir string) error {
	rec, err := install.LoadRecord(configDir)
	if err != nil {
		return err
	}
	if err := install.UninstallWindows(install.OSWindowsHost{}, rec); err != nil {
		return err
	}
	if err := os.Remove(InstalledBinary); err != nil && !errors.Is(err, os.ErrNotExist) {
		// We may be that very binary; schedule deletion at next reboot.
		p, _ := windows.UTF16PtrFromString(InstalledBinary)
		_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	return nil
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
