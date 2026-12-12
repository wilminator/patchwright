//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A program that removes its own binary (an admin running the installed
// agent's `uninstall`) must leave the install path free when it returns.
func TestRemoveBinaryOwnImage(t *testing.T) {
	if os.Getenv("PW_TEST_REMOVE_SELF") != "" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		removeBinary(exe)
		if _, err := os.Stat(exe); !os.IsNotExist(err) {
			t.Fatalf("still there: %v", err)
		}
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "Temp"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "app")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(dir, "self.exe")
	if err := copyFile(self, copyPath); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	cmd := exec.Command(copyPath, "-test.run=^TestRemoveBinaryOwnImage$")
	// SystemRoot points at our directory only in moveAside's child process;
	// ComSpec keeps the real cmd.exe.
	cmd.Env = append(os.Environ(), "PW_TEST_REMOVE_SELF=1", "SystemRoot="+root, "PATH="+filepath.Join(systemRoot(), "System32"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s: it waited for a lock that cannot go away", d)
	}
	if err := os.Remove(dir); err != nil {
		t.Errorf("install directory is not free: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		left, _ := filepath.Glob(filepath.Join(root, "Temp", "*"))
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("not deleted after exit: %v", left)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
