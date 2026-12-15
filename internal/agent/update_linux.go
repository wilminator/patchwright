//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// prepareUpdater puts a copy of the staged binary next to the installed one
// and returns the copy, which is what runs `apply-update`. discard removes
// it again, for when it could not be started.
//
// Why not run the staged file where it is: on SELinux-enforcing systems
// (RHEL, Rocky, Fedora, ...) a file under /etc is labelled etc_t. systemd
// (domain init_t) runs such a file without changing domain, and init_t may
// not rename the bin_t binary in /usr/local/bin ("permission denied" on the
// swap). A file created in /usr/local/bin gets that directory's label,
// bin_t, and systemd runs it as unconfined_service_t, like the agent itself.
// So the policy stays as it is: no chcon, no new module.
//
// The service account cannot write there, so in sudo mode root does the
// copy. `install` creates a new file with the destination's default label
// (it does not take over the source's).
func prepareUpdater(staged, installed string, elev Elevation) (exe string, discard func(), err error) {
	exe = installed + install.LinuxUpdaterSuffix
	switch elev.effectiveMode() {
	case ElevateNone: // already root
		discard = func() { _ = os.Remove(exe) }
		// Not over a leftover: its label would survive a plain overwrite.
		discard()
		err = copyExecutable(staged, exe)
	case ElevateSudo:
		discard = func() { _ = exec.Command("sudo", "-n", "--", "rm", "-f", "--", exe).Run() }
		var out []byte
		if out, err = exec.Command("sudo", "-n", "--", "install", "-m", "0755", "--", staged, exe).CombinedOutput(); err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
	default:
		err = errNeedsRoot
	}
	if err != nil {
		return "", nil, fmt.Errorf("copy the updater to %s: %w", exe, err)
	}
	return exe, discard, nil
}

// removeUpdater deletes that copy. The updater calls it on itself when it is
// done: Linux allows unlinking a running executable.
func removeUpdater(installed string) { _ = os.Remove(installed + install.LinuxUpdaterSuffix) }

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
