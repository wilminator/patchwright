package ossnap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// testdata/detect/*.txt are what linuxDetectScript prints on typical
// installs. The xfs_info lines are real xfs_info layouts: xfsprogs 5.x/6.x
// (RHEL 9, Rocky 9, Amazon Linux 2023) print a reflink= field; xfsprogs
// 4.5 on Amazon Linux 2 predates reflink and prints none. Whether an
// AL2023 AMI has reflink=1 varies (the fixture assumes it does).
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "detect", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDetectScriptIsValidShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if out, err := exec.Command(sh, "-n", "-c", linuxDetectScript).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestDistroFixtures(t *testing.T) {
	for _, tc := range []struct {
		file    string
		want    []Method
		full    bool
		reflink bool
		note    string // substring expected in Notes
		detail  string // substring expected in Best.Detail
	}{
		{"rhel9-xfs-lvm.txt", []Method{MethodLVM, MethodDNFHistory}, true, true, "", "frozen by device-mapper"},
		{"rocky9-thin-lvm.txt", []Method{MethodLVM, MethodDNFHistory}, true, true, "", "thin snapshot in pool pool00 (23% used)"},
		{"al2023-xfs-nvme.txt", []Method{MethodDNFHistory}, false, true, "add an aws snapshot target", "copy-on-write copy of /etc"},
		{"al2-xfs-nvme.txt", []Method{MethodDNFHistory}, false, false, "XFS directly on /dev/nvme0n1p1", ""},
		{"ol8-btrfs.txt", []Method{MethodDNFHistory}, false, false, "without a snapper", ""},
		{"sles15-btrfs-snapper.txt", []Method{MethodSnapper, MethodPackageVersions}, true, false, "", "snapper rollback"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			p := newProvider(nil, Settings{})
			f := parseLinuxFacts(fixture(t, tc.file))
			if f.XFSReflink != tc.reflink {
				t.Fatalf("reflink %v, want %v", f.XFSReflink, tc.reflink)
			}
			c := p.linuxCapabilities(f)
			var got []Method
			for _, m := range c.Methods {
				got = append(got, m.Method)
			}
			if strings.Join(asStrings(got), ",") != strings.Join(asStrings(tc.want), ",") {
				t.Fatalf("methods %v, want %v (notes %v)", got, tc.want, c.Notes)
			}
			if c.Best.FullRollback != tc.full {
				t.Fatalf("full_rollback %v", c.Best.FullRollback)
			}
			if tc.note != "" && !strings.Contains(strings.Join(c.Notes, "\n"), tc.note) {
				t.Fatalf("notes %q lack %q", c.Notes, tc.note)
			}
			if tc.detail != "" && !strings.Contains(c.Best.Detail, tc.detail) {
				t.Fatalf("detail %q lacks %q", c.Best.Detail, tc.detail)
			}
			// A host with a disk-level method never gets the /etc copy:
			// the snapshot already covers /etc.
			if c.Best.FullRollback && strings.Contains(strings.Join(c.Notes, " ")+c.Best.Detail, "/etc") {
				t.Fatalf("disk-level host offered /etc copy: %+v", c)
			}
		})
	}
}

func TestThinPoolTooFull(t *testing.T) {
	d := strings.Replace(fixture(t, "rocky9-thin-lvm.txt"), "lvm_pool_data=23.41", "lvm_pool_data=93.80", 1)
	c := newProvider(nil, Settings{}).linuxCapabilities(parseLinuxFacts(d))
	if c.Best.Method != MethodDNFHistory || !strings.Contains(strings.Join(c.Notes, " "), "pool00 is 94% full") {
		t.Fatalf("%+v", c)
	}
}

func TestStratisRootIsReportedNotSnapshotted(t *testing.T) {
	d := "root_fstype=xfs\nroot_source=/dev/stratis/pool1/root\nstratis_tool=1\ndmi_vendor=Dell Inc.\npkg=dnf\n"
	c := newProvider(nil, Settings{}).linuxCapabilities(parseLinuxFacts(d))
	if c.Best.Method != MethodDNFHistory || !strings.Contains(strings.Join(c.Notes, " "), "Stratis") {
		t.Fatalf("%+v", c)
	}
}

func TestOldFiveFieldLVMLineStillParses(t *testing.T) {
	f := parseLinuxFacts("lvm=rhel|root|100|50|-wi-ao----\n")
	if f.LVM == nil || f.LVM.Pool != "" || f.PoolDataPercent != -1 {
		t.Fatalf("%+v", f)
	}
}

// lvcreate does the freeze itself (dm suspend); Patchwright must never
// freeze the root, which would deadlock lvcreate's own metadata backup
// under /etc/lvm. It flushes first so the freeze is short.
func TestLVMCreateSyncsAndNeverFreezes(t *testing.T) {
	for _, tc := range []struct{ file, want string }{
		{"rhel9-xfs-lvm.txt", "sync && lvcreate -s -n 'pw-5-db1-20261211T000000Z' -L 3480m 'rhel/root'"},
		{"rocky9-thin-lvm.txt", "sync && lvcreate -s -n 'pw-5-db1-20261211T000000Z' 'rl/root'"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			host := linuxHost(fixture(t, tc.file)).
				On("tar -C /boot", fake.Response{}).
				On("lvcreate", fake.Response{})
			p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
			ref := takeSnapshot(t, p)
			if !ran(host, tc.want) || ran(host, "fsfreeze") || ran(host, "xfs_freeze") {
				t.Fatalf("commands:\n%s", scripts(host))
			}
			if ref.Extra["etc_copy"] != "" {
				t.Fatalf("LVM snapshot made an /etc copy: %+v", ref)
			}
		})
	}
}

// A failed lvcreate leaves nothing frozen (nothing was frozen by us) and
// removes the /boot archive it made.
func TestLVMCreateFailureLeavesNoFreezeOrArchive(t *testing.T) {
	host := linuxHost(fixture(t, "rhel9-xfs-lvm.txt")).
		On("tar -C /boot", fake.Response{}).
		On("lvcreate", fake.Response{ExitCode: 5, Stderr: "Volume group \"rhel\" has insufficient free space (10 extents): 870 required."}).
		On("rm -f", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	_, err := p.Snapshot(context.Background(), snapshot.VMRef{Kind: Kind, ID: "7"}, "pw-1", snapshot.Options{})
	if err == nil || ran(host, "fsfreeze") || !ran(host, "rm -f '/var/lib/patchwright/ossnap/pw-1-boot.tar'") {
		t.Fatalf("err %v\n%s", err, scripts(host))
	}
}

func TestReflinkEtcCopyLifecycle(t *testing.T) {
	host := linuxHost(fixture(t, "al2023-xfs-nvme.txt")).
		On("dnf history list", fake.Response{Stdout: dnfHistory4}).
		On("cp -a --reflink=always /etc", fake.Response{Stdout: "copied\n"}).
		On("rm -rf", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := takeSnapshot(t, p)
	want := "/var/lib/patchwright/ossnap/pw-5-db1-20261211T000000Z-etc"
	if method(ref) != MethodDNFHistory || ref.ID != "12" || ref.Extra["etc_copy"] != want || ref.Extra["full_rollback"] != "false" {
		t.Fatalf("ref %+v", ref)
	}
	// Revert is the package rollback only: /etc is never copied back.
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if ran(host, "cp -a '"+want) || ran(host, "/etc/ ") {
		t.Fatalf("revert restored /etc:\n%s", scripts(host))
	}
	if err := p.Delete(context.Background(), ref); err != nil || !ran(host, "rm -rf '"+want+"'") {
		t.Fatalf("%v\n%s", err, scripts(host))
	}
}

func TestReflinkEtcCopyIsBestEffort(t *testing.T) {
	// cp prints nothing on failure (e.g. /var is another file system):
	// the snapshot still succeeds, without an /etc copy.
	host := linuxHost(fixture(t, "al2023-xfs-nvme.txt")).
		On("dnf history list", fake.Response{Stdout: dnfHistory4}).
		On("cp -a --reflink=always /etc", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := takeSnapshot(t, p)
	if ref.Extra["etc_copy"] != "" || ref.ID != "12" {
		t.Fatalf("ref %+v", ref)
	}
	// Without a copy, delete has nothing to do on the host.
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	// And the setting turns it off entirely.
	host2 := linuxHost(fixture(t, "al2023-xfs-nvme.txt")).On("dnf history list", fake.Response{Stdout: dnfHistory4})
	p = newProvider(&fakeConn{srv: linuxSrv(), before: host2}, Settings{DisableReflinkBackup: true})
	takeSnapshot(t, p)
	if ran(host2, "reflink") {
		t.Fatal(scripts(host2))
	}
}

func TestRmEtcRefusesForeignPaths(t *testing.T) {
	for _, d := range []string{"/etc", "/var/lib/patchwright/ossnap/../../../etc", "/tmp/x-etc", "/var/lib/patchwright/ossnap/x"} {
		if s := rmEtc(snapshot.SnapshotRef{Extra: map[string]string{"etc_copy": d}}); s != "" {
			t.Fatalf("%q -> %q", d, s)
		}
	}
}

// The XFS-no-LVM revert path needs no reboot: it is dnf history only.
func TestXFSNoLVMRevertDoesNotReboot(t *testing.T) {
	host := fake.New(transport.SSH).
		On("boot_id", fake.Response{Stdout: bootA}).
		On("dnf history list", fake.Response{Stdout: "    13 | -y upgrade | 2026-12-11 02:00 | Upgrade | 5\n" + dnfHistory4}).
		On("dnf -y history rollback", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := snapshot.SnapshotRef{Kind: Kind, VM: snapshot.VMRef{ID: "7"}, ID: "12",
		Extra: map[string]string{"method": "dnf_history", "os_family": "linux", "pkg_tool": "dnf"}}
	if err := p.Revert(context.Background(), ref); err != nil || ran(host, "reboot") || !ran(host, "history rollback '12'") {
		t.Fatalf("%v\n%s", err, scripts(host))
	}
}
