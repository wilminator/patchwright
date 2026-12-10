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
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows service identity. The service runs as LocalSystem, which Windows
// Update and installers require.
const (
	serviceName    = "PatchwrightAgent"
	serviceDisplay = "Patchwright Agent"
)

// InstalledBinary is where install copies the executable.
var InstalledBinary = filepath.Join(programFiles(), "Patchwright", "patchwright-agent.exe")

func programFiles() string {
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

// InstallService copies the binary, registers it with the Service Control
// Manager (automatic start, restart on failure) and starts it.
func InstallService(configDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	// Stop and remove an existing registration first so the binary can be
	// replaced (Windows locks running executables).
	if s, err := m.OpenService(serviceName); err == nil {
		stopAndWait(s)
		_ = s.Delete()
		s.Close()
		time.Sleep(time.Second) // SCM deletes asynchronously
	}
	if err := copySelf(InstalledBinary); err != nil {
		return fmt.Errorf("copy binary: %w", err)
	}
	s, err := m.CreateService(serviceName, InstalledBinary, mgr.Config{
		DisplayName:      serviceDisplay,
		Description:      "Runs Patchwright patch jobs on this machine over an outbound tunnel.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true, // let networking settle after boot
	}, "run", "--config-dir", configDir)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	// Restart 5s after each crash; reset the failure count after a day.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	return s.Start()
}

// UninstallService stops and deletes the service and the installed binary.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		stopAndWait(s)
		if err := s.Delete(); err != nil {
			s.Close()
			return err
		}
		s.Close()
	}
	time.Sleep(time.Second)
	if err := os.Remove(InstalledBinary); err != nil && !errors.Is(err, os.ErrNotExist) {
		// We may be that very binary; schedule deletion at next reboot.
		p, _ := windows.UTF16PtrFromString(InstalledBinary)
		_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	return nil
}

func stopAndWait(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for i := 0; i < 30 && st.State != svc.Stopped; i++ {
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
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
