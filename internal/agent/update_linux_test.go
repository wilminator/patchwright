//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/agent/install"
)

// The updater must run from next to the installed binary (SELinux: the label
// of /usr/local/bin), never from the config directory.
func TestPrepareUpdaterCopiesNextToInstalledBinary(t *testing.T) {
	staged := filepath.Join(t.TempDir(), stagedName())
	bin := t.TempDir()
	installed := filepath.Join(bin, "patchwright-agent")
	if err := os.WriteFile(staged, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A leftover of an earlier update is replaced.
	if err := os.WriteFile(installed+install.LinuxUpdaterSuffix, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	exe, discard, err := prepareUpdater(staged, installed, Elevation{Mode: ElevateNone})
	if err != nil {
		t.Fatal(err)
	}
	if exe != installed+".update" {
		t.Fatalf("updater is %s", exe)
	}
	b, err := os.ReadFile(exe)
	fi, serr := os.Stat(exe)
	if err != nil || serr != nil || string(b) != "new" || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("copy: %q %v %v", b, err, serr)
	}
	discard()
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Fatalf("discard left the copy (%v)", err)
	}
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	removeUpdater(installed)
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Fatalf("removeUpdater left the copy (%v)", err)
	}
}

// fakeSudo puts a `sudo` on PATH that logs its arguments and exits with code.
func fakeSudo(t *testing.T, code string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$*\" >>'" + log + "'\nexit " + code + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func TestPrepareUpdaterThroughSudo(t *testing.T) {
	log := fakeSudo(t, "0")
	exe, discard, err := prepareUpdater("/etc/pw/update/new", "/usr/local/bin/patchwright-agent", Elevation{Mode: ElevateSudo})
	if err != nil {
		t.Fatal(err)
	}
	discard()
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	want := "-n -- install -m 0755 -- /etc/pw/update/new " + exe + "\n-n -- rm -f -- " + exe + "\n"
	if string(got) != want {
		t.Fatalf("sudo calls:\n%s\nwant:\n%s", got, want)
	}
}

func TestPrepareUpdaterReportsRefusal(t *testing.T) {
	fakeSudo(t, "1")
	_, _, err := prepareUpdater("/a", "/b", Elevation{Mode: ElevateSudo})
	if err == nil || !strings.Contains(err.Error(), "copy the updater to /b.update") {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := prepareUpdater("/a", "/b", Elevation{Mode: ElevateShims}); err == nil {
		t.Fatal("restricted mode must be refused")
	}
}
