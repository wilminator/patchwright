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
//
// viaSudo changes the first signal to SIGTERM. The unprivileged agent
// cannot signal the root processes sudo started, only sudo itself; sudo
// relays catchable signals to its command (sudoWrapper), which tears down
// the root-side tree. SIGKILL cannot be relayed, so it would kill sudo and
// orphan everything under it. If the command still has not exited after
// cmd.WaitDelay, os/exec sends SIGKILL to sudo as a last resort.
func setProcessGroup(cmd *exec.Cmd, viaSudo bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	sig := syscall.SIGKILL
	if viaSudo {
		sig = syscall.SIGTERM
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, sig)
	}
}
