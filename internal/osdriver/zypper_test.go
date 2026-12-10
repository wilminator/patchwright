package osdriver

import (
	"context"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestZypParseListUpdates(t *testing.T) {
	ups, err := zypParseListUpdates(linuxFixture(t, "sles-15.6.zypper-list-updates.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 4 {
		t.Fatalf("got %d", len(ups))
	}
	if u := ups[0]; u.Name != "libopenssl3" || u.CurrentVersion != "3.1.4-150600.5.10.1" || u.NewVersion != "3.1.4-150600.5.15.1" || u.Arch != "x86_64" {
		t.Errorf("first = %+v", u)
	}
	if u := ups[3]; u.Name != "timezone" || u.CurrentVersion != "" {
		t.Errorf("missing edition-old = %+v", u)
	}
	if _, err := zypParseListUpdates("not xml <"); err == nil {
		t.Error("expected xml error")
	}
}

func TestZypParseListPatches(t *testing.T) {
	ps, err := zypParseListPatches(linuxFixture(t, "sles-15.6.zypper-list-patches.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 {
		t.Fatalf("applied patch must be skipped; got %+v", ps)
	}
	if ps[1].Severity != "Critical" || ps[1].Summary != "Security update for the Linux Kernel" {
		t.Errorf("kernel patch = %+v", ps[1])
	}
}

// TestZypSLES12Shapes covers zypper 1.13 on SLES 12 SP5 (LTSS / LTSS
// Extended Security): list-updates has no edition-old attribute, so the
// installed version must come from rpm, and patch names use the
// SLE-SERVER-12-SP5 prefix. The XML schema is otherwise the same as 15.
func TestZypSLES12Shapes(t *testing.T) {
	ups, err := zypParseListUpdates(linuxFixture(t, "sles-12.5.zypper-list-updates.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 2 || ups[1].Name != "kernel-default" || ups[1].CurrentVersion != "" || !ups[1].RebootLikely {
		t.Errorf("updates = %+v", ups)
	}
	ps, err := zypParseListPatches(linuxFixture(t, "sles-12.5.zypper-list-patches.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].Severity != "Important" || !strings.HasPrefix(ps[0].Name, "SUSE-SLE-SERVER-12-SP5") {
		t.Errorf("patches = %+v", ps)
	}
}

func TestZypParsePatchInfo(t *testing.T) {
	m := zypParsePatchInfo(linuxFixture(t, "sles-15.6.zypper-patch-info"))
	ssl := m["SUSE-SLE-Module-Basesystem-15-SP6-2024-4100"]
	if strings.Join(ssl, ",") != "libopenssl-3-devel\x00x86_64,libopenssl3\x00x86_64,openssl-3\x00x86_64,openssl-3\x00src" {
		t.Errorf("openssl patch packages = %q", ssl)
	}
	// The description mentions kernel-default.x86_64 too; only the
	// Conflicts section may count.
	if k := m["SUSE-SLE-Module-Basesystem-15-SP6-2024-4180"]; len(k) != 2 {
		t.Errorf("kernel patch packages = %q", k)
	}
}

func zypFake(t *testing.T, listUpdates string) *fake.Transport {
	return fake.New(transport.SSH).
		On("list-updates", fake.Response{Stdout: listUpdates}).
		On("list-patches", fake.Response{Stdout: linuxFixture(t, "sles-15.6.zypper-list-patches.xml"), ExitCode: 101}).
		On("info -t patch", fake.Response{Stdout: linuxFixture(t, "sles-15.6.zypper-patch-info")}).
		On("rpm -qa", fake.Response{Stdout: "timezone\t(none)\t2024a\t150000.75.28.1\tx86_64\n"}).
		On("needs-rebooting", fake.Response{ExitCode: 102})
}

func TestZypperAvailableUpdatesEndToEnd(t *testing.T) {
	ft := zypFake(t, linuxFixture(t, "sles-15.6.zypper-list-updates.xml"))
	d, _ := Get("zypper")
	ups, err := d.AvailableUpdates(context.Background(), ft)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]model.Update{}
	for _, u := range ups {
		by[u.Name] = u
	}
	if u := by["kernel-default"]; !u.Security || u.Severity != "Critical" || u.Advisory != "SUSE-SLE-Module-Basesystem-15-SP6-2024-4180" || !u.RebootLikely {
		t.Errorf("kernel = %+v", u)
	}
	if u := by["libopenssl3"]; !u.Security || u.Severity != "Important" {
		t.Errorf("libopenssl3 = %+v", u)
	}
	if u := by["timezone"]; u.Security || u.CurrentVersion != "2024a-150000.75.28.1" {
		t.Errorf("timezone = %+v", u)
	}
	for _, c := range ft.Commands {
		if strings.Contains(c.Script, "info -t patch") && !strings.Contains(c.Script, "'SUSE-SLE-Module-Basesystem-15-SP6-2024-4100'") {
			t.Errorf("info command = %q", c.Script)
		}
	}
}

func TestZypperInstallSecurityRerunsAfterSelfUpdate(t *testing.T) {
	empty := `<?xml version='1.0'?><stream><update-status version="0.6"><update-list></update-list></update-status></stream>`
	before := zypFake(t, linuxFixture(t, "sles-15.6.zypper-list-updates.xml")).
		On("zypper --non-interactive patch", fake.Response{ExitCode: 103})
	pt := &linuxPhaseTransport{Before: before, After: zypFake(t, empty), Trigger: "\x00never"}
	// The trigger never matches; zypSwitchAfter flips to After itself once
	// the third patch run is done.
	d, _ := Get("zypper")
	res, err := d.Install(context.Background(), &zypSwitchAfter{linuxPhaseTransport: pt, n: 3}, model.InstallParams{SecurityOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 3 || !res.RebootRequired { // timezone is not security
		t.Errorf("res = %+v", res)
	}
	runs := 0
	for _, s := range pt.Scripts {
		if strings.Contains(s, "zypper --non-interactive patch --category security") {
			runs++
		}
	}
	if runs != 3 {
		t.Errorf("patch ran %d times, want 3 (rerun on exit 103, capped)", runs)
	}
}

// zypSwitchAfter flips the phase transport after n patch runs.
type zypSwitchAfter struct {
	*linuxPhaseTransport
	n int
}

func (z *zypSwitchAfter) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	r, err := z.linuxPhaseTransport.Run(ctx, c)
	if strings.Contains(c.Script, "zypper --non-interactive patch") {
		z.n--
		if z.n == 0 {
			z.switched = true
		}
	}
	return r, err
}

func TestZypperRebootRequired(t *testing.T) {
	d, _ := Get("zypper")
	ft := fake.New(transport.SSH).On("needs-rebooting", fake.Response{ExitCode: 0})
	if r, _, err := d.RebootRequired(context.Background(), ft); r || err != nil {
		t.Errorf("got %v %v", r, err)
	}
	ft = fake.New(transport.SSH).On("needs-rebooting", fake.Response{ExitCode: 102})
	if r, _, err := d.RebootRequired(context.Background(), ft); !r || err != nil {
		t.Errorf("got %v %v", r, err)
	}
	// The script folds zypper's "unknown command" (SLES 12) into the
	// /run/reboot-needed check, so the driver only ever sees 0 or 102.
	if !strings.Contains(zypRebootScript, "/run/reboot-needed") {
		t.Error("reboot script lost its flag-file fallback")
	}
}
