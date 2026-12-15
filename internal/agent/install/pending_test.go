package install

import (
	"errors"
	"slices"
	"testing"
)

func TestCancelLinuxPendingUninstall(t *testing.T) {
	f := newFakeLinux()
	f.paths["pkill"] = "/usr/bin/pkill"
	f.failRuns["pkill"] = errors.New("exit status 1") // nothing matched
	CancelLinuxPendingUninstall(f)
	want := []string{
		"run systemctl stop patchwright-agent-uninstall-*.service",
		"run pkill -f patchwright-agent uninstall --config-dir .* --delay ",
	}
	if !slices.Equal(f.log, want) {
		t.Errorf("log = %q, want %q", f.log, want)
	}

	// Neither tool: nothing to run.
	f = newFakeLinux()
	delete(f.paths, "systemctl")
	CancelLinuxPendingUninstall(f)
	if len(f.log) != 0 {
		t.Errorf("log = %q", f.log)
	}
}

func TestCancelWindowsPendingUninstall(t *testing.T) {
	f := newFakeWindows()
	CancelWindowsPendingUninstall(f)
	want := []string{"stop processes patchwright-uninstall-"}
	if !slices.Equal(f.log, want) {
		t.Errorf("log = %q, want %q", f.log, want)
	}
}
