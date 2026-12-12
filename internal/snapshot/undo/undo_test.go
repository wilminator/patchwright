package undo

import (
	"context"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func host(mgr, listing string) *fake.Transport {
	return fake.New(transport.SSH).
		On("command -v", fake.Response{Stdout: mgr + "\n"}).
		On("pw-undo:", fake.Response{Stdout: listing})
}

var linux = model.Server{ID: 1, OSFamily: "linux"}

func TestAptGoneVersionsAreNotUndoable(t *testing.T) {
	// openssl's installed version was superseded and left the archive (only
	// the dpkg status entry remains); curl's is still in the release pocket.
	ups := []model.Update{
		{Name: "openssl", CurrentVersion: "3.0.13-1", NewVersion: "3.0.13-2"},
		{Name: "curl", CurrentVersion: "8.5.0-1", NewVersion: "8.5.0-2"},
		{Name: "brand-new", NewVersion: "1.0"}, // nothing installed: nothing to undo
	}
	listing := ` openssl | 3.0.13-2 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 openssl | 3.0.13-1 | /var/lib/dpkg/status
   curl | 8.5.0-2 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
   curl | 8.5.0-1 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
`
	r := Check(context.Background(), host("apt-get", listing), linux, ups)
	if r.Total != 2 || r.NotUndoable != 1 || r.Undoable() || r.Manager != "apt" {
		t.Fatalf("report = %+v", r)
	}
	if len(r.Names) != 1 || r.Names[0] != "openssl 3.0.13-1" {
		t.Fatalf("names = %v", r.Names)
	}
}

func TestDNFListing(t *testing.T) {
	ups := []model.Update{
		{Name: "bash", CurrentVersion: "0:5.1.8-6.el9", NewVersion: "5.1.8-9.el9"},
		{Name: "kernel", CurrentVersion: "5.14.0-1", NewVersion: "5.14.0-2"},
	}
	listing := `bash.x86_64    5.1.8-6.el9    baseos
bash.x86_64    5.1.8-9.el9    baseos
kernel.x86_64  5.14.0-2       baseos
`
	r := Check(context.Background(), host("dnf", listing), linux, ups)
	if r.NotUndoable != 1 || r.Names[0] != "kernel 5.14.0-1" {
		t.Fatalf("report = %+v", r)
	}
}

func TestZypperIgnoresInstalledRows(t *testing.T) {
	ups := []model.Update{{Name: "vim", CurrentVersion: "9.0-1", NewVersion: "9.0-2"}}
	listing := `S | Name | Type    | Version | Arch   | Repository
--+------+---------+---------+--------+------------------
i | vim  | package | 9.0-1   | x86_64 | (System Packages)
v | vim  | package | 9.0-2   | x86_64 | Update
`
	r := Check(context.Background(), host("zypper", listing), linux, ups)
	if r.NotUndoable != 1 {
		t.Fatalf("report = %+v", r)
	}
}

func TestAllAvailable(t *testing.T) {
	ups := []model.Update{{Name: "curl", CurrentVersion: "1", NewVersion: "2"}}
	r := Check(context.Background(), host("apt-get", " curl | 1 | http://x/ y\n"), linux, ups)
	if !r.Undoable() {
		t.Fatalf("report = %+v", r)
	}
}

func TestWindowsAndFailuresAreUnknown(t *testing.T) {
	ups := []model.Update{{Name: "KB1", CurrentVersion: "x"}}
	r := Check(context.Background(), fake.New(transport.WinRM), model.Server{OSFamily: "windows"}, ups)
	if !r.Unknown || r.Undoable() {
		t.Fatalf("windows = %+v", r)
	}
	r = Check(context.Background(), fake.New(transport.SSH).On("command -v", fake.Response{}), linux, ups)
	if !r.Unknown || r.Undoable() {
		t.Fatalf("no manager = %+v", r)
	}
	r = Check(context.Background(), fake.New(transport.SSH).
		On("command -v", fake.Response{Stdout: "dnf\n"}).
		On("pw-undo:", fake.Response{ExitCode: 1, Stderr: "boom"}), linux, ups)
	if !r.Unknown {
		t.Fatalf("failed listing = %+v", r)
	}
}

func TestSelect(t *testing.T) {
	all := []model.Update{{Name: "a", Security: true}, {Name: "b"}}
	if got := Select(all, model.InstallParams{SecurityOnly: true}); len(got) != 1 || got[0].Name != "a" {
		t.Fatal(got)
	}
	if got := Select(all, model.InstallParams{Packages: []string{"b"}}); len(got) != 1 || got[0].Name != "b" {
		t.Fatal(got)
	}
	if got := Select(all, model.InstallParams{}); len(got) != 2 {
		t.Fatal(got)
	}
}
