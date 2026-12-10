//go:build !windows

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPosixCommandArgv(t *testing.T) {
	ctx := t.Context()
	script := "echo 'a b'; exit 3"
	if c := posixCommand(ctx, script, false, Elevation{Mode: ElevateSudo}); !slices.Equal(c.Args, []string{"/bin/sh", "-c", script}) {
		t.Errorf("unprivileged: %q", c.Args)
	}
	c := posixCommand(ctx, script, true, Elevation{Mode: ElevateSudo})
	if !slices.Equal(c.Args, []string{"sudo", "-n", "--", "/bin/sh", "-c", sudoWrapper, "sh", script}) {
		t.Errorf("sudo: %q", c.Args)
	}
	if c := posixCommand(ctx, script, true, Elevation{Mode: ElevateNone}); !slices.Equal(c.Args, []string{"/bin/sh", "-c", script}) {
		t.Errorf("none: %q", c.Args)
	}
	c = posixCommand(ctx, script, true, Elevation{Mode: ElevateShims, ShimDir: "/shims"})
	if !slices.Equal(c.Args, []string{"/bin/sh", "-c", script}) {
		t.Errorf("shims argv: %q", c.Args)
	}
	var path string
	for _, kv := range c.Env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	if !strings.HasPrefix(path, "/shims:") {
		t.Errorf("shims PATH %q", path)
	}
}

func TestWithPathPrefixNoPath(t *testing.T) {
	env := withPathPrefix([]string{"A=1"}, "/s")
	if len(env) != 2 || !strings.HasPrefix(env[1], "PATH=/s:/usr/local/sbin") {
		t.Fatalf("%q", env)
	}
}

// runWrapper runs sudoWrapper without sudo, the way sudo would start it.
func runWrapper(ctx context.Context, script string) *exec.Cmd {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", sudoWrapper, "sh", script)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so `kill 0` stays inside the test's group
	return c
}

func TestSudoWrapperPassesScriptAndExitCode(t *testing.T) {
	out, err := runWrapper(t.Context(), `printf '%s|' "$0" "x y"; exit 7`).Output()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 7 {
		t.Fatalf("exit: %v", err)
	}
	if string(out) != "/bin/sh|x y|" {
		t.Fatalf("out %q", out)
	}
}

// TestSudoWrapperForwardsTerm simulates sudo relaying SIGTERM to the
// wrapper alone and checks that the script's own children die too.
func TestSudoWrapperForwardsTerm(t *testing.T) {
	pidFile := t.TempDir() + "/pid"
	c := runWrapper(t.Context(), "sleep 30 & echo $! > "+pidFile+"; wait")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	var child int
	deadline := time.Now().Add(5 * time.Second)
	for child == 0 && time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(b), "\n") {
			child = atoi(strings.TrimSpace(string(b)))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("script never started")
	}
	_ = c.Process.Signal(syscall.SIGTERM) // only the wrapper, like sudo does
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		t.Fatal("wrapper did not exit on SIGTERM")
	}
	deadline = time.Now().Add(5 * time.Second)
	for alive(child) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(child, syscall.SIGKILL)
			t.Fatal("grandchild survived SIGTERM to the wrapper")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// alive reports whether pid exists and is not a zombie. An orphaned child
// is only reaped if the container's PID 1 does that job, so a zombie counts
// as dead here.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true // no procfs (macOS): trust kill(0)
	}
	// Format: "pid (comm) S ..."; comm may contain spaces, so find the last ')'.
	s := string(b)
	if i := strings.LastIndexByte(s, ')'); i >= 0 && i+2 < len(s) {
		return s[i+2] != 'Z'
	}
	return true
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
