package ossnap

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// fakeConn hands out a "before reboot" transport until that transport has
// run a command containing rebootMarker, then the "after" transport, which
// answers with a different boot id. That simulates a host restarting.
type fakeConn struct {
	mu           sync.Mutex
	srv          model.Server
	before       *fake.Transport
	after        *fake.Transport
	rebootMarker string
	connects     int
}

func (c *fakeConn) Connect(context.Context, int64) (transport.Transport, model.Server, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.connects++
	if c.after != nil && c.rebootMarker != "" && ran(c.before, c.rebootMarker) {
		return c.after, c.srv, nil
	}
	return c.before, c.srv, nil
}

func ran(t *fake.Transport, substr string) bool {
	for _, c := range t.Commands {
		if strings.Contains(c.Script, substr) {
			return true
		}
	}
	return false
}

func scripts(t *fake.Transport) string {
	var sb strings.Builder
	for _, c := range t.Commands {
		sb.WriteString(c.Script)
		sb.WriteString("\n----\n")
	}
	return sb.String()
}

func newProvider(conn Connector, s Settings) *Provider {
	return &Provider{Settings: s.withDefaults(), Conn: conn, Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}
}

func linuxSrv() model.Server   { return model.Server{ID: 7, Name: "db1", OSFamily: "linux"} }
func windowsSrv() model.Server { return model.Server{ID: 7, Name: "win1", OSFamily: "windows"} }

const bootA, bootB = "11111111-aaaa", "22222222-bbbb"

func linuxHost(detect string) *fake.Transport {
	return fake.New(transport.SSH).
		On("pw-ossnap: detect", fake.Response{Stdout: detect}).
		On("boot_id", fake.Response{Stdout: bootA + "\n"})
}

func takeSnapshot(t *testing.T, p *Provider) snapshot.SnapshotRef {
	t.Helper()
	ctx := context.Background()
	vm, err := p.Locate(ctx, snapshot.Target{ServerID: 7, Hostname: "db1"})
	if err != nil {
		t.Fatalf("locate: %v", err)
	}
	ref, err := p.Snapshot(ctx, vm, "pw-5-db1-20261211T000000Z", snapshot.Options{})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return ref
}

// ---- detection ----

const (
	detectSnapper = "root_fstype=btrfs\nroot_source=/dev/vda2[/@/.snapshots/1/snapshot]\nsnapper_root=1\npkg=zypper\n"
	// 20 GiB root LV, 10 GiB free in the VG, /boot separate.
	detectLVM     = "root_fstype=xfs\nroot_source=/dev/mapper/rhel-root\nboot_separate=1\nlvm=rhel|root|21474836480|10737418240|-wi-ao----\npkg=dnf\n"
	detectLVMFull = "root_fstype=xfs\nroot_source=/dev/mapper/rhel-root\nlvm=rhel|root|21474836480|104857600|-wi-ao----\npkg=dnf\n"
	detectThin    = "root_fstype=ext4\nroot_source=/dev/mapper/vg-root\nlvm=vg|root|21474836480|0|Vwi-aotz--\npkg=apt-get\n"
	detectZFS     = "root_fstype=zfs\nroot_source=rpool/ROOT/ubuntu\nzfs_tool=1\npkg=apt-get\n"
	detectPlain   = "root_fstype=ext4\nroot_source=/dev/sda1\npkg=apt-get\n"
)

func TestLinuxCapabilities(t *testing.T) {
	p := newProvider(nil, Settings{})
	for _, tc := range []struct {
		name, detect string
		s            Settings
		want         []Method
		full         bool
	}{
		{"snapper", detectSnapper, Settings{}, []Method{MethodSnapper, MethodPackageVersions}, true},
		{"lvm", detectLVM, Settings{}, []Method{MethodLVM, MethodDNFHistory}, true},
		{"lvm without free space", detectLVMFull, Settings{}, []Method{MethodDNFHistory}, false},
		{"thin lvm needs no free space", detectThin, Settings{}, []Method{MethodLVM, MethodPackageVersions}, true},
		{"zfs", detectZFS, Settings{}, []Method{MethodZFS, MethodPackageVersions}, true},
		{"plain ext4", detectPlain, Settings{}, []Method{MethodPackageVersions}, false},
		{"package rollback disabled", detectPlain, Settings{DisablePackageRollback: true}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.Settings = tc.s.withDefaults()
			c := p.linuxCapabilities(parseLinuxFacts(tc.detect))
			var got []Method
			for _, m := range c.Methods {
				got = append(got, m.Method)
			}
			if strings.Join(asStrings(got), ",") != strings.Join(asStrings(tc.want), ",") {
				t.Fatalf("methods %v, want %v (notes %v)", got, tc.want, c.Notes)
			}
			if len(tc.want) == 0 {
				if c.Best != nil || len(c.Notes) == 0 {
					t.Fatalf("best %v notes %v", c.Best, c.Notes)
				}
				return
			}
			if c.Best.Method != tc.want[0] || c.Best.FullRollback != tc.full {
				t.Fatalf("best %+v", c.Best)
			}
			if !c.Best.FullRollback && len(c.Notes) == 0 {
				t.Fatal("package-only hosts must explain why")
			}
		})
	}
}

func asStrings(ms []Method) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = string(m)
	}
	return out
}

func TestLocateUnsupported(t *testing.T) {
	host := linuxHost(detectPlain)
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{DisablePackageRollback: true})
	if _, err := p.Locate(context.Background(), snapshot.Target{ServerID: 7}); !errors.Is(err, snapshot.ErrUnsupported) {
		t.Fatalf("got %v", err)
	}
	// Unscanned servers have no OS family yet.
	p = newProvider(&fakeConn{srv: model.Server{ID: 7}, before: host}, Settings{})
	if _, err := p.Locate(context.Background(), snapshot.Target{ServerID: 7}); err == nil || !strings.Contains(err.Error(), "scan") {
		t.Fatalf("got %v", err)
	}
}

// ---- Linux methods ----

func TestSnapperLifecycle(t *testing.T) {
	before := linuxHost(detectSnapper).
		On("snapper -c root create", fake.Response{Stdout: "42\n"}).
		On("snapper -c root rollback", fake.Response{Stdout: "Creating read-only snapshot of current system. (Snapshot 43.)\nCreating read-write snapshot of snapshot 42. (Snapshot 44.)\nSetting default subvolume to snapshot 44.\n"}).
		On("systemctl reboot", fake.Response{}).
		On("snapper -c root delete", fake.Response{ExitCode: 1, Stderr: "Snapshot '42' not found."})
	after := fake.New(transport.SSH).On("boot_id", fake.Response{Stdout: bootB}).
		On("snapper -c root delete", fake.Response{ExitCode: 1, Stderr: "Snapshot '42' not found."})
	conn := &fakeConn{srv: linuxSrv(), before: before, after: after, rebootMarker: "systemctl reboot"}
	p := newProvider(conn, Settings{})

	ref := takeSnapshot(t, p)
	if ref.ID != "42" || method(ref) != MethodSnapper || ref.Extra["full_rollback"] != "true" || ref.Extra["requires_reboot"] != "true" {
		t.Fatalf("ref %+v", ref)
	}
	for _, c := range before.Commands {
		if c.Shell == transport.POSIX && strings.Contains(c.Script, "snapper") && !c.Sudo {
			t.Fatalf("snapper without sudo: %s", c.Script)
		}
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !ran(before, "snapper -c root rollback '42'") || !ran(after, "boot_id") {
		t.Fatalf("commands:\n%s", scripts(before))
	}
	// A snapshot that is already gone counts as deleted.
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
}

func TestLVMLifecycle(t *testing.T) {
	before := linuxHost(detectLVM).
		On("tar -C /boot", fake.Response{}).
		On("lvcreate", fake.Response{Stdout: "Logical volume \"pw\" created.\n"}).
		On("lvs --noheadings -o lv_attr", fake.Response{Stdout: "  swi-a-s---\n"}).
		On("lvconvert --merge", fake.Response{Stdout: "Delaying merge since origin is open.\nMerging of snapshot rhel/pw will occur on next activation of rhel/root.\n"}).
		On("mktemp -d /var/tmp/pw-boot", fake.Response{}).
		On("systemctl reboot", fake.Response{})
	// After the reboot the merge is done; delete runs on the new boot.
	after := fake.New(transport.SSH).On("boot_id", fake.Response{Stdout: bootB}).On("lvremove", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: before, after: after, rebootMarker: "systemctl reboot"}, Settings{})

	ref := takeSnapshot(t, p)
	// 20% of 20 GiB = 4096 MiB, which fits in the 10 GiB free.
	if ref.ID != "rhel/pw-5-db1-20261211T000000Z" || ref.Extra["size_mb"] != "4096" || ref.Extra["boot_tar"] == "" {
		t.Fatalf("ref %+v", ref)
	}
	if !ran(before, "lvcreate -s -n 'pw-5-db1-20261211T000000Z' -L 4096m 'rhel/root'") {
		t.Fatalf("commands:\n%s", scripts(before))
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	s := scripts(before)
	// Order matters: merge first (most likely to fail), then /boot, then reboot.
	if m, b, r := strings.Index(s, "lvconvert --merge"), strings.Index(s, "mktemp -d /var/tmp/pw-boot"), strings.Index(s, "systemctl reboot"); m < 0 || b < m || r < b {
		t.Fatalf("revert order wrong:\n%s", s)
	}
	if !strings.Contains(s, "mountpoint -q") {
		t.Fatal("boot restore must skip mount points such as /boot/efi")
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !ran(after, "lvremove -y 'rhel/pw-5-db1-20261211T000000Z'") || !ran(after, "rm -f '/var/lib/patchwright/ossnap/pw-5-db1-20261211T000000Z-boot.tar'") {
		t.Fatalf("delete:\n%s", scripts(after))
	}
}

func TestLVMRevertRefusesInvalidSnapshot(t *testing.T) {
	host := linuxHost(detectLVM).On("lvs --noheadings -o lv_attr", fake.Response{Stdout: "  swi-I-s---\n"})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := snapshot.SnapshotRef{Kind: Kind, VM: snapshot.VMRef{ID: "7"}, ID: "rhel/pw",
		Extra: map[string]string{"method": "lvm", "os_family": "linux"}}
	err := p.Revert(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "invalid") || ran(host, "lvconvert") {
		t.Fatalf("err %v\n%s", err, scripts(host))
	}
}

func TestLVMCreateCleansUpBootArchiveOnFailure(t *testing.T) {
	host := linuxHost(detectLVM).
		On("tar -C /boot", fake.Response{}).
		On("lvcreate", fake.Response{ExitCode: 5, Stderr: "Volume group \"rhel\" has insufficient free space"}).
		On("rm -f", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	vm := snapshot.VMRef{Kind: Kind, ID: "7"}
	ref, err := p.Snapshot(context.Background(), vm, "pw-1", snapshot.Options{})
	if err == nil || !strings.Contains(err.Error(), "insufficient") || ref.Extra["boot_tar"] != "" || !ran(host, "rm -f") {
		t.Fatalf("err %v ref %+v", err, ref)
	}
}

func TestZFSLifecycle(t *testing.T) {
	before := linuxHost(detectZFS).
		On("zfs snapshot", fake.Response{}).
		On("zfs rollback", fake.Response{}).
		On("systemctl reboot", fake.Response{})
	after := fake.New(transport.SSH).On("boot_id", fake.Response{Stdout: bootB}).On("zfs destroy", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: before, after: after, rebootMarker: "systemctl reboot"}, Settings{})
	ref := takeSnapshot(t, p)
	if ref.ID != "rpool/ROOT/ubuntu@pw-5-db1-20261211T000000Z" || ref.Extra["boot_tar"] != "" {
		t.Fatalf("ref %+v", ref)
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !ran(before, "zfs rollback 'rpool/ROOT/ubuntu@pw-5-db1-20261211T000000Z'") {
		t.Fatal(scripts(before))
	}
	if err := p.Delete(context.Background(), ref); err != nil || !ran(after, "zfs destroy") {
		t.Fatal(err)
	}
}

const dnfHistory4 = `ID     | Command line                          | Date and time    | Action(s)      | Altered
-------------------------------------------------------------------------------------------------------
    12 | -y update                             | 2026-12-01 02:00 | Upgrade        |   31 EE
    11 | install -y nginx                      | 2026-11-20 10:12 | Install        |    3
     1 |                                       | 2026-01-01 00:00 | Install        |  412 EE
`

const dnfHistory5 = `ID Command line             Date and time       Action(s) Altered
14 dnf5 upgrade -y          2026-12-11 02:00:00                31
13 dnf5 install htop        2026-12-10 09:00:00                 1
`

func TestParseHistoryLastID(t *testing.T) {
	if got := parseHistoryLastID(dnfHistory4); got != 12 {
		t.Fatal(got)
	}
	if got := parseHistoryLastID(dnfHistory5); got != 14 {
		t.Fatal(got)
	}
	if got := parseHistoryLastID("No transactions\n"); got != 0 {
		t.Fatal(got)
	}
}

func TestDNFHistoryLifecycle(t *testing.T) {
	host := linuxHost(detectLVMFull).On("dnf history list", fake.Response{Stdout: dnfHistory4})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := takeSnapshot(t, p)
	if ref.ID != "12" || method(ref) != MethodDNFHistory || ref.Extra["full_rollback"] != "false" || ref.Extra["requires_reboot"] != "false" {
		t.Fatalf("ref %+v", ref)
	}
	// Nothing installed since: revert does nothing.
	if err := p.Revert(context.Background(), ref); err != nil || ran(host, "history rollback") {
		t.Fatalf("%v\n%s", err, scripts(host))
	}
	// After an install (newer transaction), roll back to 12. No reboot.
	host2 := fake.New(transport.SSH).
		On("boot_id", fake.Response{Stdout: bootA}).
		On("dnf history list", fake.Response{Stdout: "    13 | -y update | 2026-12-11 02:00 | Upgrade | 5\n" + dnfHistory4}).
		On("dnf -y history rollback", fake.Response{})
	p.Conn = &fakeConn{srv: linuxSrv(), before: host2}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !ran(host2, "dnf -y history rollback '12'") || ran(host2, "reboot") {
		t.Fatal(scripts(host2))
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
}

func TestVersionTargets(t *testing.T) {
	saved := parseManifest("openssl:amd64\t3.0.2-0ubuntu1.10\ntzdata:all\t2024a-1\ncurl:amd64\t7.81.0-1\ngone:amd64\t1.0\n")
	cur := parseManifest("openssl:amd64\t3.0.2-0ubuntu1.12\ntzdata:all\t2024b-1\ncurl:amd64\t7.81.0-1\nnewpkg:amd64\t2.0\n")
	got := strings.Join(versionTargets(saved, cur, "apt-get"), " ")
	if got != "gone:amd64=1.0 openssl:amd64=3.0.2-0ubuntu1.10 tzdata=2024a-1" {
		t.Fatal(got)
	}
	z := versionTargets(parseManifest("glibc.x86_64\t2.31-150300.63.1\ngpg-pubkey.(none)\tx\n"), parseManifest("glibc.x86_64\t2.31-150300.70.1\n"), "zypper")
	if strings.Join(z, " ") != "glibc.x86_64=2.31-150300.63.1" {
		t.Fatal(z)
	}
}

func TestPackageVersionsLifecycle(t *testing.T) {
	host := linuxHost(detectPlain).
		On("mkdir -p /var/lib/patchwright/ossnap", fake.Response{}).
		On("cat '/var/lib/patchwright/ossnap/", fake.Response{Stdout: "openssl:amd64\t3.0.2-0ubuntu1.10\ncurl:amd64\t7.81.0-1\n"}).
		On("dpkg-query", fake.Response{Stdout: "openssl:amd64\t3.0.2-0ubuntu1.12\ncurl:amd64\t7.81.0-1\n"}).
		On("apt-get install", fake.Response{}).
		On("rm -f", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{})
	ref := takeSnapshot(t, p)
	if ref.ID != "/var/lib/patchwright/ossnap/pw-5-db1-20261211T000000Z.pkgs" || ref.Extra["pkg_tool"] != "apt-get" {
		t.Fatalf("ref %+v", ref)
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !ran(host, "apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold 'openssl:amd64=3.0.2-0ubuntu1.10'") {
		t.Fatal(scripts(host))
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
}

func TestRebootTimeout(t *testing.T) {
	host := linuxHost(detectSnapper).On("snapper -c root rollback", fake.Response{}).On("systemctl reboot", fake.Response{})
	p := newProvider(&fakeConn{srv: linuxSrv(), before: host}, Settings{RebootTimeoutMinutes: 5})
	clock := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	p.Now = func() time.Time { return clock }
	p.Sleep = func(_ context.Context, d time.Duration) error { clock = clock.Add(d); return nil }
	ref := snapshot.SnapshotRef{Kind: Kind, VM: snapshot.VMRef{ID: "7"}, ID: "3", Extra: map[string]string{"method": "snapper", "os_family": "linux"}}
	err := p.Revert(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "did not come back") {
		t.Fatalf("got %v", err)
	}
}

func TestDecodeSettings(t *testing.T) {
	if _, err := DecodeSettings([]byte(`{"lvm_snapshot_pecent": 5}`)); err == nil {
		t.Fatal("typo accepted")
	}
	if _, err := DecodeSettings([]byte(`{"lvm_snapshot_percent": 101}`)); err == nil {
		t.Fatal("bad percent accepted")
	}
	s, err := DecodeSettings(nil)
	if err != nil || s.LVMSnapshotPercent != 20 || s.RebootTimeoutMinutes != 45 {
		t.Fatal(s, err)
	}
}

func TestWithConnectorRoutesOnlyOSKind(t *testing.T) {
	called := false
	next := func(snapshot.ProviderConfig, []byte) (snapshot.Provider, error) { called = true; return nil, nil }
	build := WithConnector(next, &fakeConn{})
	p, err := build(snapshot.ProviderConfig{Kind: Kind}, nil)
	if err != nil || p.(*Provider).Conn == nil || called {
		t.Fatal(p, err, called)
	}
	if _, _ = build(snapshot.ProviderConfig{Kind: snapshot.KindVMware}, nil); !called {
		t.Fatal("vmware not delegated")
	}
}

func TestProtectionLevels(t *testing.T) {
	for _, tc := range []struct {
		name, detect, method string
		want                 snapshot.Level
	}{
		{"snapper is a real snapshot", detectSnapper, "", snapshot.LevelFull},
		{"apt on plain ext4 is package-level only", detectPlain, "", snapshot.LevelPackage},
		{"forcing a method the host lacks is none", detectPlain, "zfs", snapshot.LevelNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProvider(&fakeConn{srv: linuxSrv(), before: linuxHost(tc.detect)}, Settings{})
			got, err := p.Protection(context.Background(), snapshot.Target{ServerID: 7, Method: tc.method})
			if err != nil || got.Level != tc.want {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	// Package-level methods switched off: a plain host cannot be protected.
	p := newProvider(&fakeConn{srv: linuxSrv(), before: linuxHost(detectPlain)}, Settings{DisablePackageRollback: true})
	if got, _ := p.Protection(context.Background(), snapshot.Target{ServerID: 7}); got.Level != snapshot.LevelNone {
		t.Fatalf("%+v", got)
	}
}
