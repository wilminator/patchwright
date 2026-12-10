package agent

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

// Elevation modes: how the agent satisfies a run request with Sudo=true.
//
// Background: on Linux the installed service runs as the unprivileged
// "patchwright" account (docs/agent.md). Most of what the server asks for
// (reading package lists, computing checksums, copying files to /tmp) needs
// no privileges, so it runs as that account. Commands the server marks with
// Sudo (installing updates, rebooting) need root and are elevated here.
const (
	// ElevateSudo runs the script as root with `sudo -n /bin/sh -c ...`.
	// It needs the sudoers rule written by `install` (full mode). This is
	// the default when the agent is not root.
	ElevateSudo = "sudo"
	// ElevateShims runs the script as the service account with ShimDir at
	// the front of PATH. ShimDir holds wrappers named apt-get, dnf, ... that
	// call `sudo -n` for the real binary, which the restricted sudoers
	// allow-list permits. Anything else in the script stays unprivileged.
	ElevateShims = "shims"
	// ElevateNone ignores Sudo (the agent already runs as root/SYSTEM).
	ElevateNone = "none"
)

// Elevation configures privilege elevation for run requests.
type Elevation struct {
	Mode    string // one of the Elevate* constants; "" means automatic
	ShimDir string // for ElevateShims
}

// effectiveMode resolves "" to ElevateNone for root (or Windows, where the
// service account is already an administrator) and ElevateSudo otherwise.
func (e Elevation) effectiveMode() string {
	if e.Mode != "" {
		return e.Mode
	}
	if isWindows || os.Geteuid() == 0 {
		return ElevateNone
	}
	return ElevateSudo
}

// sudoWrapper is the root-side shell that sudo starts. It runs the real
// script ($1) as a child and, when it gets SIGTERM/SIGHUP/SIGINT, forwards
// SIGTERM to its whole process group.
//
// Why: when a job is cancelled the agent signals its own process group, but
// the agent is unprivileged and cannot signal root processes. Only sudo
// itself receives the signal; sudo then relays it to the one process it
// started (this shell). A plain `sh -c SCRIPT` would die and leave e.g. a
// running apt-get behind holding the dpkg lock. This shell, being root, can
// pass the signal on to everything the script started.
//
// "trap - TERM" first clears the trap so the shell's own kill does not
// recurse. sudo ignores signals sent from its command's process group, so
// the kill does not bounce back through sudo either. The child's exit
// status becomes ours via `wait`.
const sudoWrapper = `trap 'trap - TERM HUP INT; kill -TERM 0' TERM HUP INT
/bin/sh -c "$1" &
wait $!`

// posixCommand builds the exec.Cmd for a POSIX script, applying elevation.
func posixCommand(ctx context.Context, script string, sudo bool, e Elevation) *exec.Cmd {
	if !sudo {
		return exec.CommandContext(ctx, "/bin/sh", "-c", script)
	}
	switch e.effectiveMode() {
	case ElevateSudo:
		// -n: never prompt for a password; fail at once instead of hanging.
		// The script is one argv element ($1 of the wrapper), so it is never
		// re-parsed or quoted. "sh" fills $0.
		return exec.CommandContext(ctx, "sudo", "-n", "--", "/bin/sh", "-c", sudoWrapper, "sh", script)
	case ElevateShims:
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
		cmd.Env = withPathPrefix(os.Environ(), e.ShimDir)
		return cmd
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", script)
}

// withPathPrefix returns env with dir prepended to PATH.
func withPathPrefix(env []string, dir string) []string {
	out := make([]string, 0, len(env)+1)
	found := false
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			kv = "PATH=" + dir + ":" + v
			found = true
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, "PATH="+dir+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return out
}
