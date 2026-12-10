//go:build !windows

package agent

import (
	"os/exec"
	"syscall"
)

const isWindows = false

// setProcessGroup puts the shell in its own process group and makes
// cancellation kill the whole group. Without this, killing /bin/sh would
// leave e.g. a running `apt-get` orphaned and still holding the dpkg lock.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
