//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// spawnDetached starts exe with args as root, detached from the service.
//
// Preferred: `systemd-run --collect`, which runs the command as its own
// transient unit. When `systemctl disable --now patchwright-agent` later
// stops our unit, systemd kills processes in *that unit's* cgroup; a child
// we forked ourselves would be at the mercy of KillMode. A transient unit
// is a different cgroup, so it survives. systemd-run returns as soon as the
// unit is started, so we can wait for it and report a refusal (e.g. sudo
// saying no) to the server.
//
// Fallback (no systemd-run): a new session (setsid) with no stdio, which
// survives because the unit uses KillMode=process. That child runs for
// several seconds, so we do not wait for it; a quick `sudo -n true` first
// turns a sudo refusal into an error instead of a silent no-op.
func spawnDetached(exe string, args []string, elev Elevation, unitPrefix string) error {
	var prefix []string
	switch elev.effectiveMode() {
	case ElevateNone: // already root
	case ElevateSudo:
		prefix = []string{"sudo", "-n", "--"}
	default:
		return errNeedsRoot
	}
	if p, err := exec.LookPath("systemd-run"); err == nil {
		unit := unitPrefix + "-" + strconv.FormatInt(time.Now().Unix(), 10)
		argv := append(append(prefix, p, "--quiet", "--collect", "--unit="+unit, exe), args...)
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("start uninstaller: %v: %s", err, out)
		}
		return nil
	}
	if len(prefix) > 0 {
		if out, err := exec.Command("sudo", "-n", "true").CombinedOutput(); err != nil {
			return fmt.Errorf("sudo refused: %v: %s", err, out)
		}
	}
	argv := append(append(prefix, exe), args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devnull.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start uninstaller: %w", err)
	}
	return cmd.Process.Release()
}

// CancelPendingUninstall stops a removal the server scheduled that has not
// finished, so it cannot undo the install that follows.
func CancelPendingUninstall(warnf func(format string, args ...any)) {
	install.CancelLinuxPendingUninstall(install.OSLinuxHost{Warnf: warnf})
}

// ScheduleOwnDeletion is a no-op on Linux: a running binary can simply be
// unlinked, which UninstallService already does.
func ScheduleOwnDeletion() {}
