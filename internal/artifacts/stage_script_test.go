package artifacts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The staging script must refuse a directory another user prepared and
// accept (and lock down) a fresh one.
func TestLinuxStageScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	run := func(dir string) error {
		return exec.Command("sh", "-c", linuxStageScript(dir)).Run()
	}
	base := t.TempDir()

	fresh := filepath.Join(base, "pw", "abc")
	if err := run(fresh); err != nil {
		t.Fatalf("fresh dir: %v", err)
	}
	if st, err := os.Stat(fresh); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("staging dir mode: %v %v", st, err)
	}

	// A symlinked parent (the attack: /tmp/patchwright -> somewhere else).
	target := t.TempDir()
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := run(filepath.Join(link, "abc")); err == nil {
		t.Fatal("a symlinked staging parent was accepted")
	}
}
