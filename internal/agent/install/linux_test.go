package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdUnitGolden(t *testing.T) {
	golden(t, "unit-service.golden", SystemdUnit(LinuxOptions{}))
	golden(t, "unit-root.golden", SystemdUnit(LinuxOptions{RunAs: RunAsRoot}))
	u := SystemdUnit(LinuxOptions{})
	// The properties the design depends on, spelled out so a careless
	// "harden the unit" change fails loudly here and not on a server.
	for _, want := range []string{"User=patchwright\n", "NoNewPrivileges=no\n", "ProtectSystem=no\n", "Restart=always\n", "KillMode=process\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	// systemd 252 (RHEL 9) turns these into NoNewPrivileges=yes when User= is set.
	for _, bad := range []string{"\nLockPersonality=", "\nRestrictRealtime=", "\nNoNewPrivileges=yes"} {
		if strings.Contains(u, bad) {
			t.Errorf("service-account unit must not set %q: it disables sudo on systemd 252", bad)
		}
	}
	if strings.Contains(SystemdUnit(LinuxOptions{RunAs: RunAsRoot}), "User=") {
		t.Error("root unit must not set User=")
	}
}

func TestSudoersGolden(t *testing.T) {
	golden(t, "sudoers-full.golden", Sudoers(LinuxOptions{}, nil))
	paths := map[string]string{
		"apt-get": "/usr/bin/apt-get", "dpkg": "/usr/bin/dpkg",
		"systemctl": "/usr/bin/systemctl", "shutdown": "/usr/sbin/shutdown",
	}
	golden(t, "sudoers-restricted.golden", Sudoers(LinuxOptions{SudoMode: SudoRestricted}, paths))
}

// TestSudoersVisudo checks the generated rules with the real parser when
// visudo is available (it usually is not in CI containers).
func TestSudoersVisudo(t *testing.T) {
	visudo, err := exec.LookPath("visudo")
	if err != nil {
		t.Skip("visudo not installed")
	}
	paths := map[string]string{"apt-get": "/usr/bin/apt-get", "systemctl": "/usr/bin/systemctl"}
	for name, o := range map[string]LinuxOptions{
		"full":       {},
		"restricted": {SudoMode: SudoRestricted},
	} {
		// Mirror writeSudoers: classic sudo accepts the requiretty line;
		// sudo-rs rejects it, so the installer retries without it. One of
		// the two variants must validate.
		var errs []string
		ok := false
		for _, omit := range []bool{false, true} {
			o.omitRequiretty = omit
			f := filepath.Join(t.TempDir(), "s")
			_ = os.WriteFile(f, []byte(Sudoers(o, paths)), 0o440)
			out, err := exec.Command(visudo, "-cf", f).CombinedOutput()
			if err == nil {
				ok = true
				break
			}
			errs = append(errs, fmt.Sprintf("omitRequiretty=%v: %v %s", omit, err, out))
		}
		if !ok {
			t.Errorf("%s: no variant validated: %v", name, errs)
		}
	}
}

func TestShim(t *testing.T) {
	golden(t, "shim-apt-get.golden", Shim("/usr/bin/apt-get"))
	if sh, err := exec.LookPath("sh"); err == nil {
		f := filepath.Join(t.TempDir(), "shim")
		_ = os.WriteFile(f, []byte(Shim("/it's/odd")), 0o755)
		if out, err := exec.Command(sh, "-n", f).CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}

func TestAccountCommands(t *testing.T) {
	render := func(c [][]string) string {
		var b strings.Builder
		for _, a := range c {
			b.WriteString(strings.Join(a, " ") + "\n")
		}
		return b.String()
	}
	shadow, err := AccountCommands(LinuxOptions{}, LinuxTools{Useradd: true, Groupadd: true, Usermod: true, Nologin: "/usr/sbin/nologin"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	busybox, err := AccountCommands(LinuxOptions{}, LinuxTools{Adduser: true, Addgroup: true, Nologin: "/sbin/nologin"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	existing, _ := AccountCommands(LinuxOptions{}, LinuxTools{Useradd: true, Groupadd: true, Usermod: true, Nologin: "/usr/sbin/nologin"}, true, true)
	golden(t, "account-commands.golden", "# shadow-utils\n"+render(shadow)+"# busybox\n"+render(busybox)+"# already exists\n"+render(existing))
	if _, err := AccountCommands(LinuxOptions{}, LinuxTools{}, false, false); err == nil {
		t.Fatal("want error with no tools")
	}
}

func TestInstallLinuxSequences(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts LinuxOptions
	}{
		{"service-full", LinuxOptions{}},
		{"service-restricted", LinuxOptions{SudoMode: SudoRestricted}},
		{"root", LinuxOptions{RunAs: RunAsRoot}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeLinux()
			rec, err := InstallLinux(h, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			out := strings.Join(h.log, "\n") + "\n\n# files\n"
			for _, k := range sortedKeys(h.files) {
				out += "== " + k + "\n" + h.files[k]
			}
			golden(t, "install-linux-"+tc.name+".golden", out)
			if tc.opts.RunAs != RunAsRoot && (!rec.Created || rec.Account != "patchwright") {
				t.Errorf("record %+v", rec)
			}
		})
	}
}

func TestInstallLinuxReinstallKeepsCreated(t *testing.T) {
	h := newFakeLinux()
	h.users["patchwright"], h.groups["patchwright"] = true, true
	rec, err := InstallLinux(h, LinuxOptions{Previous: &Record{Account: "patchwright", Created: true}})
	if err != nil || !rec.Created {
		t.Fatalf("%+v %v", rec, err)
	}
	for _, l := range h.log {
		if strings.HasPrefix(l, "run useradd") || strings.HasPrefix(l, "run groupadd") {
			t.Errorf("recreated existing account: %s", l)
		}
	}
	// An account that was already there before our first install is not ours.
	h = newFakeLinux()
	h.users["patchwright"], h.groups["patchwright"] = true, true
	if rec, _ := InstallLinux(h, LinuxOptions{}); rec.Created {
		t.Error("pre-existing account marked as created")
	}
}

func TestInstallLinuxBadSudoersNotInstalled(t *testing.T) {
	h := newFakeLinux()
	h.failRuns["/usr/sbin/visudo"] = errors.New("parse error")
	if _, err := InstallLinux(h, LinuxOptions{}); err == nil {
		t.Fatal("want error")
	}
	if _, ok := h.files[LinuxSudoersFile]; ok {
		t.Fatal("invalid sudoers moved into place")
	}
	if !strings.Contains(strings.Join(h.log, "\n"), "rm "+linuxSudoersTmp) {
		t.Fatal("temp file not removed")
	}
}

// sudo-rs (newer Ubuntu) rejects `!requiretty`; install must retry without
// it rather than fail.
func TestInstallLinuxSudoRsWithoutRequiretty(t *testing.T) {
	h := newFakeLinux()
	h.visudoRejects = "requiretty"
	if _, err := InstallLinux(h, LinuxOptions{}); err != nil {
		t.Fatalf("install: %v", err)
	}
	got, ok := h.files[LinuxSudoersFile]
	if !ok {
		t.Fatal("sudoers not installed")
	}
	if strings.Contains(got, "requiretty") {
		t.Fatalf("requiretty kept:\n%s", got)
	}
	if !strings.Contains(got, "NOPASSWD: ALL") {
		t.Fatalf("rule missing:\n%s", got)
	}
}

func TestInstallLinuxNeedsSudo(t *testing.T) {
	h := newFakeLinux()
	delete(h.paths, "sudo")
	if _, err := InstallLinux(h, LinuxOptions{}); err == nil || !strings.Contains(err.Error(), "--run-as=root") {
		t.Fatalf("got %v", err)
	}
	if _, err := InstallLinux(h, LinuxOptions{RunAs: RunAsRoot}); err != nil {
		t.Fatalf("root mode should not need sudo: %v", err)
	}
}

func TestLinuxValidate(t *testing.T) {
	for _, o := range []LinuxOptions{{RunAs: "system"}, {SudoMode: "some"}, {RunAs: RunAsRoot, SudoMode: SudoRestricted}} {
		if o.Validate() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestUninstallLinux(t *testing.T) {
	h := newFakeLinux()
	h.groups["patchwright"] = true // userdel left the group behind
	err := UninstallLinux(h, &Record{OS: "linux", RunAs: RunAsService, Account: "patchwright", Created: true, StateDir: LinuxStateDir, ShimDir: LinuxShimDir})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "uninstall-linux.golden", strings.Join(h.log, "\n")+"\n")

	// Not ours: the account stays.
	h = newFakeLinux()
	_ = UninstallLinux(h, &Record{OS: "linux", RunAs: RunAsService, Account: "patchwright", Created: false})
	if strings.Contains(strings.Join(h.log, "\n"), "userdel") {
		t.Error("deleted an account install did not create")
	}
	// Pre-record installs (nil) just remove the service.
	if err := UninstallLinux(newFakeLinux(), nil); err != nil {
		t.Fatal(err)
	}
}
