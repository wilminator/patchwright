//go:build windows

package agent

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// prepareUpdater: on Windows the staged binary runs as it is (spawnDetached
// makes its own copy).
func prepareUpdater(staged, _ string, _ Elevation) (string, func(), error) {
	return staged, func() {}, nil
}

// removeUpdater: see ScheduleOwnDeletion, which the updater's copy uses.
func removeUpdater(string) {}

// NewUpdateHost returns the Service Control Manager-backed UpdateHost.
func NewUpdateHost() UpdateHost { return windowsUpdateHost{} }

type windowsUpdateHost struct{}

func (windowsUpdateHost) StopService() error {
	return withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		for i := 0; i < 60; i++ { // up to 30 s
			if st, err = s.Query(); err != nil {
				return err
			}
			if st.State == svc.Stopped {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return fmt.Errorf("service %s did not stop within 30 s", install.WindowsServiceName)
	})
}

func (windowsUpdateHost) StartService() error {
	return withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
		return s.Start()
	})
}

// Swap and Restore retry for a few seconds: antivirus scanners and the SCM
// can keep the executable open for a moment after the process exits.
func (windowsUpdateHost) Swap(staged, installed, backup string) error {
	return retry(func() error { return swapFiles(staged, installed, backup) })
}

func (windowsUpdateHost) Restore(backup, installed string) error {
	return retry(func() error { return restoreFiles(backup, installed) })
}

func retry(fn func() error) (err error) {
	for i := 0; i < 10; i++ {
		if err = fn(); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func withService(fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(install.WindowsServiceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", install.WindowsServiceName, err)
	}
	defer s.Close()
	return fn(s)
}
