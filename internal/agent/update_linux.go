//go:build linux

package agent

import (
	"fmt"
	"os/exec"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// NewUpdateHost returns the systemd-backed UpdateHost.
func NewUpdateHost() UpdateHost { return linuxUpdateHost{} }

type linuxUpdateHost struct{}

func (linuxUpdateHost) StopService() error  { return systemctl("stop") }
func (linuxUpdateHost) StartService() error { return systemctl("start") }

func (linuxUpdateHost) Swap(staged, installed, backup string) error {
	return swapFiles(staged, installed, backup)
}

func (linuxUpdateHost) Restore(backup, installed string) error {
	return restoreFiles(backup, installed)
}

func systemctl(verb string) error {
	if out, err := exec.Command("systemctl", verb, install.LinuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s %s: %v: %s", verb, install.LinuxUnitName, err, out)
	}
	return nil
}
