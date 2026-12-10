package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestRpmVerCmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1.0a", "1.0", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"2.34-100.el9_4.2", "2.34-83.el9_3.12", 1},
		{"5.14.0", "5.14.0", 0},
		{"1.001", "1.1", 0},
		{"1.a", "1.1", -1},
	}
	for _, c := range cases {
		if got := rpmVerCmp(c.a, c.b); got != c.want {
			t.Errorf("rpmVerCmp(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if rpmCompareEVR("1:1.0-1", "2.0-1") != 1 {
		t.Error("epoch must win")
	}
	if rpmCompareEVR("5.14.0-362.24.1.el9_3", "5.14.0-362.8.1.el9_3") != 1 {
		t.Error("release compare")
	}
}

func TestRpmParseInventory(t *testing.T) {
	pkgs := rpmParseInventory(linuxFixture(t, "rhel-9.4.rpm-qa"))
	if len(pkgs) != 10 {
		t.Fatalf("got %d (gpg-pubkey must be skipped)", len(pkgs))
	}
	newest := rpmNewest(pkgs)
	if v := newest["openssl-libs\x00x86_64"]; v != "1:3.0.7-25.el9_3" {
		t.Errorf("epoch version = %q", v)
	}
	if v := newest["kernel-core\x00x86_64"]; v != "5.14.0-362.24.1.el9_3" {
		t.Errorf("newest kernel = %q", v)
	}
	if v := newest["bash\x00x86_64"]; v != "5.1.8-9.el9" {
		t.Errorf("no-epoch version = %q", v)
	}
}

func TestRpmSplitNEVRA(t *testing.T) {
	n, evr, a, ok := rpmSplitNEVRA("openssl-libs-1:3.0.7-27.el9.x86_64")
	if !ok || n != "openssl-libs" || evr != "1:3.0.7-27.el9" || a != "x86_64" {
		t.Errorf("got %q %q %q %v", n, evr, a, ok)
	}
	if _, _, _, ok := rpmSplitNEVRA("garbage"); ok {
		t.Error("accepted garbage")
	}
}

// Every rpm-family fixture: file, expected update count, and one package
// to spot-check.
func TestRpmParseCheckUpdateFixtures(t *testing.T) {
	cases := []struct {
		file    string
		count   int
		name    string
		version string
	}{
		{"rhel-9.4.dnf-check-update", 7, "openssl-libs", "1:3.0.7-27.el9"},
		{"ol-8.10.dnf-check-update", 4, "kernel-uek", "5.15.0-206.153.7.1.el8uek"},
		{"amzn-2023.dnf-check-update", 4, "kernel", "6.1.115-126.197.amzn2023"},
		{"centos-7.yum-check-update", 5, "selinux-policy-targeted-extra-long-name", "3.13.1-268.el7_9.2"},
		{"amzn-2.yum-check-update", 3, "openssl-libs", "1:1.0.2k-24.amzn2.0.14"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			ups := rpmParseCheckUpdate(linuxFixture(t, c.file))
			if len(ups) != c.count {
				t.Fatalf("got %d updates, want %d: %+v", len(ups), c.count, ups)
			}
			found := false
			for _, u := range ups {
				if u.Name == c.name {
					found = true
					if u.NewVersion != c.version {
						t.Errorf("%s version %q, want %q", c.name, u.NewVersion, c.version)
					}
				}
				if u.Name == "grub2" {
					t.Error("obsoleting section must be ignored")
				}
			}
			if !found {
				t.Errorf("%s not found", c.name)
			}
		})
	}
}

func TestRpmParseUpdateinfoFixtures(t *testing.T) {
	cases := []struct {
		file, key, id, sev string
		count              int
	}{
		{"rhel-9.4.dnf-updateinfo", "openssl-libs\x00x86_64", "RHSA-2024:3501", "Critical", 6},
		{"ol-8.10.dnf-updateinfo", "bind-license\x00noarch", "ELSA-2024-5241", "Important", 3},
		{"amzn-2023.dnf-updateinfo", "curl-minimal\x00x86_64", "ALAS2023-2024-760", "Moderate", 3},
		{"amzn-2.yum-updateinfo", "kernel\x00x86_64", "ALAS2KERNEL-5.10-2024-073", "Important", 2},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			m := rpmParseUpdateinfo(linuxFixture(t, c.file))
			if len(m) != c.count {
				t.Errorf("got %d entries, want %d: %v", len(m), c.count, m)
			}
			if a := m[c.key]; a.ID != c.id || a.Severity != c.sev {
				t.Errorf("%q = %+v", c.key, a)
			}
		})
	}
	// dnf5 column layout.
	m := rpmParseUpdateinfo("FEDORA-2024-abc security Moderate curl-8.6.0-10.fc40.x86_64 2024-10-01 00:00:00\n")
	if a := m["curl\x00x86_64"]; a.Severity != "Moderate" {
		t.Errorf("dnf5 = %+v", a)
	}
}

func TestRpmParseNeedsRestartingAndKernel(t *testing.T) {
	r := rpmParseNeedsRestarting(linuxFixture(t, "rhel-9.4.needs-restarting"))
	if strings.Join(r, ",") != "glibc,kernel,systemd" {
		t.Errorf("reasons = %v", r)
	}
	out := "5.14.0-362.8.1.el9_3.x86_64\n1700000000 5.14.0-362.8.1.el9_3.x86_64\n1710000000 5.14.0-362.24.1.el9_3.x86_64\npackage kernel is not installed\n"
	running, newest, reboot := rpmParseKernelCheck(out)
	if !reboot || newest != "5.14.0-362.24.1.el9_3.x86_64" || running != "5.14.0-362.8.1.el9_3.x86_64" {
		t.Errorf("got %s %s %v", running, newest, reboot)
	}
}

func dnfFake(t *testing.T, checkUpdate string, rpmqa string) *fake.Transport {
	code := 100
	if checkUpdate == "" {
		code = 0
	}
	return fake.New(transport.SSH).
		On("check-update", fake.Response{Stdout: checkUpdate, ExitCode: code}).
		On("updateinfo", fake.Response{Stdout: linuxFixture(t, "rhel-9.4.dnf-updateinfo")}).
		On("rpm -qa", fake.Response{Stdout: rpmqa}).
		On("needs-restarting", fake.Response{ExitCode: 1, Stdout: linuxFixture(t, "rhel-9.4.needs-restarting")})
}

func TestDnfAvailableUpdatesEndToEnd(t *testing.T) {
	ft := dnfFake(t, linuxFixture(t, "rhel-9.4.dnf-check-update"), linuxFixture(t, "rhel-9.4.rpm-qa"))
	d, _ := Get("dnf")
	ups, err := d.AvailableUpdates(context.Background(), ft)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]model.Update{}
	for _, u := range ups {
		by[u.Name+"."+u.Arch] = u
	}
	if u := by["openssl-libs.x86_64"]; !u.Security || u.Severity != "Critical" || u.CurrentVersion != "1:3.0.7-25.el9_3" || u.Advisory != "RHSA-2024:3501" {
		t.Errorf("openssl-libs = %+v", u)
	}
	if u := by["tzdata.noarch"]; u.Security {
		t.Errorf("bugfix advisory marked security: %+v", u)
	}
	if u := by["kernel.x86_64"]; !u.RebootLikely || u.CurrentVersion != "5.14.0-362.24.1.el9_3" {
		t.Errorf("kernel = %+v", u)
	}
	if !ft.Commands[0].Sudo {
		t.Error("check-update should run with sudo to refresh the system cache")
	}
}

func TestDnfNoUpdates(t *testing.T) {
	d, _ := Get("dnf")
	ups, err := d.AvailableUpdates(context.Background(), dnfFake(t, "", ""))
	if err != nil || len(ups) != 0 {
		t.Errorf("got %v %v", ups, err)
	}
}

func TestDnfCheckUpdateError(t *testing.T) {
	d, _ := Get("dnf")
	ft := fake.New(transport.SSH).On("check-update", fake.Response{ExitCode: 1, Stderr: "Error: Failed to download metadata for repo 'baseos'"})
	if _, err := d.AvailableUpdates(context.Background(), ft); err == nil || !strings.Contains(err.Error(), "baseos") {
		t.Errorf("err = %v", err)
	}
}

func TestDnfInstallSecurityOnly(t *testing.T) {
	// After `dnf upgrade --security` only tzdata (bugfix) remains.
	pt := &linuxPhaseTransport{
		Before: dnfFake(t, linuxFixture(t, "rhel-9.4.dnf-check-update"), linuxFixture(t, "rhel-9.4.rpm-qa")).
			On("dnf -y upgrade --security", fake.Response{}),
		After:   dnfFake(t, "tzdata.noarch 2024a-2.el9 baseos\n", linuxFixture(t, "rhel-9.4.rpm-qa")),
		Trigger: "dnf -y upgrade",
	}
	d, _ := Get("dnf")
	res, err := d.Install(context.Background(), pt, model.InstallParams{SecurityOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 6 || len(res.Failed) != 0 || !res.RebootRequired {
		t.Errorf("installed %d failed %d reboot %v", len(res.Installed), len(res.Failed), res.RebootRequired)
	}
}

func TestYumInstallNamed(t *testing.T) {
	cu := linuxFixture(t, "amzn-2.yum-check-update")
	pt := &linuxPhaseTransport{
		Before: fake.New(transport.SSH).
			On("check-update", fake.Response{Stdout: cu, ExitCode: 100}).
			On("updateinfo", fake.Response{Stdout: linuxFixture(t, "amzn-2.yum-updateinfo")}).
			On("rpm -qa", fake.Response{}).
			On("yum -y update", fake.Response{}),
		After: fake.New(transport.SSH).
			On("check-update", fake.Response{ExitCode: 0}).
			On("needs-restarting", fake.Response{ExitCode: 127}).
			On("uname -r", fake.Response{Stdout: "5.10.225-213.878.amzn2.x86_64\n1700000000 5.10.225-213.878.amzn2.x86_64\n1730000000 5.10.227-219.884.amzn2.x86_64\n"}),
		Trigger: "yum -y update",
	}
	d, _ := Get("yum")
	res, err := d.Install(context.Background(), pt, model.InstallParams{Packages: []string{"kernel", "openssl-libs.x86_64"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 2 || !res.RebootRequired {
		t.Errorf("res = %+v", res)
	}
	var cmd string
	for _, s := range pt.Scripts {
		if strings.Contains(s, "yum -y update") {
			cmd = s
		}
	}
	if !strings.Contains(cmd, "'kernel.x86_64' 'openssl-libs.x86_64'") || strings.Contains(cmd, "systemd") {
		t.Errorf("install command = %q", cmd)
	}
}

func TestRpmRebootRequired(t *testing.T) {
	d, _ := Get("dnf")
	ft := fake.New(transport.SSH).On("needs-restarting", fake.Response{ExitCode: 0})
	if r, _, err := d.RebootRequired(context.Background(), ft); err != nil || r {
		t.Errorf("exit 0: %v %v", r, err)
	}
	ft = fake.New(transport.SSH).On("needs-restarting", fake.Response{ExitCode: 1, Stdout: linuxFixture(t, "rhel-9.4.needs-restarting")})
	if r, why, err := d.RebootRequired(context.Background(), ft); err != nil || !r || len(why) != 3 {
		t.Errorf("exit 1: %v %v %v", r, why, err)
	}
	// Tool missing and kernel matches: no reboot.
	ft = fake.New(transport.SSH).
		On("needs-restarting", fake.Response{ExitCode: 127}).
		On("uname -r", fake.Response{Stdout: "3.10.0-1160.el7.x86_64\n1600000000 3.10.0-1160.el7.x86_64\n"})
	y, _ := Get("yum")
	if r, _, err := y.RebootRequired(context.Background(), ft); err != nil || r {
		t.Errorf("fallback: %v %v", r, err)
	}
}
