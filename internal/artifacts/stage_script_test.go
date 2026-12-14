package artifacts

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

// Every Linux deployment gets its own unpredictable directory directly under
// /tmp: nothing to squat, and nothing left that a different login account
// (or the agent) would have to share.
func TestLinuxRemotePathIsPerRun(t *testing.T) {
	a := model.Artifact{OSFamily: "linux", FileName: "tool.deb", SHA256: "abc"}
	d1, f1 := RemotePath(a)
	d2, _ := RemotePath(a)
	if d1 == d2 {
		t.Fatalf("same staging directory twice: %s", d1)
	}
	if !regexp.MustCompile(`^/tmp/patchwright-[0-9a-f]{32}$`).MatchString(d1) || f1 != d1+"/tool.deb" {
		t.Fatalf("remote path %q %q", d1, f1)
	}
}

// The staging script must refuse anything that is already there and create a
// fresh directory closed to everyone else.
func TestLinuxStageScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	run := func(dir string) error {
		return exec.Command("sh", "-c", linuxStageScript(dir)).Run()
	}
	base := t.TempDir()

	fresh := filepath.Join(base, "abc")
	if err := run(fresh); err != nil {
		t.Fatalf("fresh dir: %v", err)
	}
	if st, err := os.Stat(fresh); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("staging dir mode: %v %v", st, err)
	}
	if err := run(fresh); err == nil {
		t.Fatal("an existing directory was accepted")
	}

	// A symlink planted where the directory should go.
	link := filepath.Join(base, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := run(link); err == nil {
		t.Fatal("a symlink was accepted as the staging directory")
	}
}
