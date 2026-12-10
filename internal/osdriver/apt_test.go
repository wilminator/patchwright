package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestAptParseInventory(t *testing.T) {
	pkgs := aptParseInventory(linuxFixture(t, "ubuntu-24.04.dpkg-query"))
	if len(pkgs) != 9 {
		t.Fatalf("got %d packages, want 9 (rc entry skipped)", len(pkgs))
	}
	for _, p := range pkgs {
		if p.Name == "linux-image-6.8.0-31-generic" {
			t.Error("removed (rc) package reported as installed")
		}
		if p.Name == "openssh-server" && (p.Version != "1:9.6p1-3ubuntu13.5" || p.Arch != "amd64" || p.Source != "dpkg") {
			t.Errorf("openssh-server = %+v", p)
		}
	}
}

func TestAptParseSimulateUbuntu(t *testing.T) {
	ups := aptParseSimulate(linuxFixture(t, "ubuntu-24.04.apt-simulate"))
	if len(ups) != 9 {
		t.Fatalf("got %d updates, want 9", len(ups))
	}
	by := map[string]model.Update{}
	for _, u := range ups {
		by[u.Name] = u
	}
	if u := by["libc6"]; u.Security || u.CurrentVersion != "2.39-0ubuntu8.3" || u.NewVersion != "2.39-0ubuntu8.4" || u.Arch != "amd64" || !u.RebootLikely {
		t.Errorf("libc6 = %+v", u)
	}
	if u := by["openssl"]; !u.Security || u.NewVersion != "3.0.13-0ubuntu3.4" {
		t.Errorf("openssl = %+v", u)
	}
	if u := by["tzdata"]; u.Arch != "all" || !u.Security {
		t.Errorf("tzdata = %+v", u)
	}
	if u := by["linux-image-6.8.0-51-generic"]; u.CurrentVersion != "" || !u.RebootLikely || !u.Security {
		t.Errorf("new kernel = %+v", u)
	}
	if u := by["openssh-server"]; u.CurrentVersion != "1:9.6p1-3ubuntu13.5" {
		t.Errorf("epoch version = %+v", u)
	}
}

// TestAptParseSimulateSecurityByRelease checks security classification
// on every release whose archive naming differs: Debian 11 under Freexian
// ELTS ("bullseye-lts"), Debian 12 and 13 ("stable-security"), Ubuntu 18.04
// under ESM ("bionic-infra-security", "bionic-apps-security").
func TestAptParseSimulateSecurityByRelease(t *testing.T) {
	cases := []struct {
		file     string
		security map[string]bool // every package in the fixture
	}{
		{"debian-11.apt-simulate", map[string]bool{"libssl1.1": true, "openssl": true, "tzdata": false}},
		{"debian-12.apt-simulate", map[string]bool{"base-files": false, "curl": true, "libcurl4": true}},
		{"debian-13.apt-simulate", map[string]bool{
			"base-files": false, "libssl3t64": true, "openssl": true, "openssl-provider-legacy": true,
			"linux-image-6.12.57+deb13-amd64": true, "linux-image-amd64": true, "tzdata": false,
		}},
		{"ubuntu-18.04.apt-simulate", map[string]bool{"libssl1.1": true, "openssl": true, "python3-pil": true, "tzdata": false}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			ups := aptParseSimulate(linuxFixture(t, c.file))
			if len(ups) != len(c.security) {
				t.Fatalf("got %d updates, want %d: %+v", len(ups), len(c.security), ups)
			}
			for _, u := range ups {
				want, ok := c.security[u.Name]
				if !ok || u.Security != want {
					t.Errorf("%s security=%v, want %v (listed %v)", u.Name, u.Security, want, ok)
				}
			}
		})
	}
}

func TestAptOriginIsSecurity(t *testing.T) {
	cases := map[string]bool{
		"Ubuntu:24.04/noble-security":                    true,
		" Ubuntu:24.04/noble-updates":                    false,
		"UbuntuESM:20.04/focal-infra-security":           true,
		"UbuntuESM:20.04/focal-infra-updates":            false,
		"Debian-Security:12/stable-security":             true,
		"Debian-Security:11/oldoldstable-security":       true,
		"Debian-Security:10/oldstable":                   true, // pre-bullseye "buster/updates" layout
		"Debian:13.2/stable":                             false,
		"Debian:13.2/stable-updates":                     false,
		"Debian Backports:13-backports/trixie-backports": false,
		"Freexian:11/bullseye-lts":                       true,
		"":                                               false,
	}
	for in, want := range cases {
		if got := aptOriginIsSecurity(in); got != want {
			t.Errorf("%q = %v, want %v", in, got, want)
		}
	}
}

func TestAptParseReboot(t *testing.T) {
	ok, why := aptParseReboot("reboot-required\nlinux-image-6.8.0-51-generic\nlinux-base\nlinux-base\n")
	if !ok || len(why) != 2 {
		t.Errorf("got %v %v", ok, why)
	}
	ok, why = aptParseReboot("running 6.1.0-27-amd64\nlatest 6.1.0-28-amd64\n")
	if !ok || len(why) != 1 {
		t.Errorf("debian kernel: %v %v", ok, why)
	}
	if ok, _ := aptParseReboot("running 6.1.0-28-amd64\nlatest 6.1.0-28-amd64\n"); ok {
		t.Error("same kernel should not need reboot")
	}
}

func aptFake(t *testing.T, simulate string) *fake.Transport {
	return fake.New(transport.SSH).
		On("apt-get -q update", fake.Response{}).
		On("apt-get -s", fake.Response{Stdout: simulate}).
		On("reboot-required", fake.Response{Stdout: "reboot-required\nlinux-image-6.8.0-51-generic\n"})
}

func TestAptAvailableUpdatesEndToEnd(t *testing.T) {
	ft := aptFake(t, linuxFixture(t, "ubuntu-24.04.apt-simulate"))
	d, _ := Get("apt")
	ups, err := d.AvailableUpdates(context.Background(), ft)
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 9 {
		t.Errorf("got %d", len(ups))
	}
	if !ft.Commands[0].Sudo || ft.Commands[1].Sudo {
		t.Error("apt-get update needs sudo, simulation does not")
	}
}

func TestAptInstallSecurityOnly(t *testing.T) {
	// After the install only the non-security libc updates remain.
	after := strings.Join([]string{
		"Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates [amd64])",
		"Inst libc-bin [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates [amd64])",
	}, "\n")
	pt := &linuxPhaseTransport{
		Before:  aptFake(t, linuxFixture(t, "ubuntu-24.04.apt-simulate")).On("install --only-upgrade", fake.Response{}),
		After:   aptFake(t, after),
		Trigger: "install --only-upgrade",
	}
	d, _ := Get("apt")
	res, err := d.Install(context.Background(), pt, model.InstallParams{SecurityOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 7 || len(res.Failed) != 0 || !res.RebootRequired {
		t.Errorf("result = %d installed, %d failed, reboot %v", len(res.Installed), len(res.Failed), res.RebootRequired)
	}
	var install string
	for _, s := range pt.Scripts {
		if strings.Contains(s, "--only-upgrade") {
			install = s
		}
	}
	for _, want := range []string{"DEBIAN_FRONTEND=noninteractive", "--force-confold", "--force-confdef", "'openssl'", "'linux-generic'"} {
		if !strings.Contains(install, want) {
			t.Errorf("install script missing %q:\n%s", want, install)
		}
	}
	// Brand-new kernel packages come in as dependencies, never by name.
	if strings.Contains(install, "linux-image-6.8.0-51-generic") || strings.Contains(install, "'libc6'") {
		t.Errorf("install script names wrong packages:\n%s", install)
	}
}

func TestAptInstallAllReportsFailure(t *testing.T) {
	sim := linuxFixture(t, "ubuntu-24.04.apt-simulate")
	pt := &linuxPhaseTransport{
		Before:  aptFake(t, sim).On("dist-upgrade", fake.Response{ExitCode: 100, Stderr: "E: Sub-process /usr/bin/dpkg returned an error code (1)"}),
		After:   aptFake(t, sim),
		Trigger: "-y -q",
	}
	// Order matters: "apt-get -s ... dist-upgrade" must match the -s rule
	// first, which aptFake registered before the dist-upgrade rule.
	d, _ := Get("apt")
	res, err := d.Install(context.Background(), pt, model.InstallParams{})
	if err == nil || !strings.Contains(err.Error(), "dpkg returned an error") {
		t.Fatalf("err = %v", err)
	}
	if len(res.Failed) != 9 {
		t.Errorf("failed = %d", len(res.Failed))
	}
}

func TestAptInstallRejectsBadName(t *testing.T) {
	d, _ := Get("apt")
	ft := fake.New(transport.SSH)
	if _, err := d.Install(context.Background(), ft, model.InstallParams{Packages: []string{"-o APT::Foo=1"}}); err == nil {
		t.Fatal("expected error")
	}
	if len(ft.Commands) != 0 {
		t.Error("ran commands despite invalid name")
	}
}
