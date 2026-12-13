package osdriver

import (
	"context"
	"errors"
	"fmt"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func winFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestParseWindowsOS covers every supported server and client shape. The
// first two fixtures come from the original detect script, which sent no
// productType or registry values; they must still parse.
func TestParseWindowsOS(t *testing.T) {
	cases := []struct{ file, version, name string }{
		{"windows-2012r2-detect.out", "6.3.9600", "Windows Server 2012 R2 Standard (server)"},
		{"windows-2022-detect.out", "10.0.20348", "Windows Server 2022 Datacenter (server)"},

		{"windows-2012r2-v2-detect.out", "6.3.9600", "Windows Server 2012 R2 Standard (server)"},
		{"windows-2016-dc-detect.out", "10.0.14393", "Windows Server 2016 Standard (server, domain controller)"},
		{"windows-2019-core-detect.out", "10.0.17763", "Windows Server 2019 Datacenter (server, Server Core)"},
		{"windows-2022-azure-detect.out", "10.0.20348", "Windows Server 2022 Datacenter: Azure Edition (server, Server Core)"},
		// Same build as Windows 11 24H2; ProductType 3 makes it a server.
		{"windows-2025-detect.out", "10.0.26100", "Windows Server 2025 Standard (server)"},

		{"windows-10-22h2-pro-detect.out", "10.0.19045", "Windows 10 Pro 22H2 (client)"},
		{"windows-10-ltsc2019-detect.out", "10.0.17763", "Windows 10 Enterprise LTSC 2019 1809 (client)"},
		{"windows-10-ltsc2021-detect.out", "10.0.19044", "Windows 10 Enterprise LTSC 2021 21H2 (client)"},
		{"windows-11-23h2-education-fr-detect.out", "10.0.22631", "Windows 11 Éducation 23H2 (client)"},
		{"windows-11-24h2-pro-detect.out", "10.0.26100", "Windows 11 Pro 24H2 (client)"},
		{"windows-11-25h2-enterprise-detect.out", "10.0.26200", "Windows 11 Enterprise 25H2 (client)"},
		{"windows-11-iot-ltsc2024-detect.out", "10.0.26100", "Windows 11 IoT Enterprise LTSC 2024 24H2 (client)"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			info, err := ParseWindowsOS(winFixture(t, c.file))
			if err != nil {
				t.Fatal(err)
			}
			want := OSInfo{Family: "windows", ID: "windows", Version: c.version, Name: c.name}
			if info != want {
				t.Errorf("got %+v, want %+v", info, want)
			}
		})
	}
}

// TestWinFriendlyNameFallbacks covers inputs no fixture has: a caption that
// disagrees with the build, builds newer than our table, and no data at all.
func TestWinFriendlyNameFallbacks(t *testing.T) {
	cases := []struct {
		in   winOSJSON
		want string
	}{
		// Caption says 10 but build 26100 + workstation is Windows 11: trust
		// the build and name the edition from EditionID.
		{winOSJSON{Caption: "Microsoft Windows 10 Pro", Version: "10.0.26100", BuildNumber: "26100", ProductType: 1, EditionID: "Professional", DisplayVersion: "24H2"},
			"Windows 11 Pro 24H2 (client)"},
		// A future client build: still Windows 11, feature update from registry.
		{winOSJSON{Caption: "Microsoft Windows 11 Pro", Version: "10.0.27000", BuildNumber: "27000", ProductType: 1, DisplayVersion: "27H2"},
			"Windows 11 Pro 27H2 (client)"},
		// A future server build: keep the caption.
		{winOSJSON{Caption: "Microsoft Windows Server 2028 Datacenter", Version: "10.0.30000", BuildNumber: "30000", ProductType: 3},
			"Windows Server 2028 Datacenter (server)"},
		// Build number missing: derived from Version.
		{winOSJSON{Caption: "Microsoft Windows 11 Home", Version: "10.0.22631", ProductType: 1},
			"Windows 11 Home 23H2 (client)"},
		{winOSJSON{Version: "10.0.1"}, "Windows 10.0.1 (client)"},
	}
	for _, c := range cases {
		if got := winFriendlyName(c.in); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.in, got, c.want)
		}
	}
}

func TestWinExtractJSON(t *testing.T) {
	for _, in := range []string{"", "no markers", "===PW-BEGIN===\n{}", "===PW-BEGIN===\n\n===PW-END==="} {
		if _, ok := winExtractJSON([]byte(in)); ok {
			t.Errorf("%q: expected no payload", in)
		}
	}
	// The last marker pair wins, and CRLF is fine.
	got, ok := winExtractJSON([]byte("===PW-BEGIN===\r\n1\r\n===PW-END===\r\n===PW-BEGIN===\r\n2\r\n===PW-END===\r\n"))
	if !ok || string(got) != "2" {
		t.Errorf("got %q %v", got, ok)
	}
}

func TestWinListShapes(t *testing.T) {
	cases := map[string][]string{
		`["a","b"]`:                     {"a", "b"},
		`"a"`:                           {"a"},
		`null`:                          nil,
		`[]`:                            {},
		`{"value":["a","b"],"Count":2}`: {"a", "b"},
	}
	for in, want := range cases {
		var l winList[string]
		if err := l.UnmarshalJSON([]byte(in)); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if len(l) != len(want) || (len(want) > 0 && !reflect.DeepEqual([]string(l), want)) {
			t.Errorf("%s: got %#v, want %#v", in, l, want)
		}
	}
}

func TestParseWindowsInventory2022(t *testing.T) {
	inv, err := ParseWindowsInventory(winFixture(t, "windows-2022-inventory.out"))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Package{
		{Name: "7-Zip 23.01 (x64)", Version: "23.01", Arch: "x64", Source: "registry"},
		{Name: "Google Chrome", Version: "122.0.6261.112", Arch: "x86", Source: "registry"},
		{Name: "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135", Version: "14.38.33135.0", Arch: "x86", Source: "registry"},
		{Name: "VMware Tools", Version: "12.3.5.22544099", Arch: "x64", Source: "registry"},
		{Name: "KB5034439", Source: "hotfix"},
		{Name: "KB5034612", Source: "hotfix"},
		{Name: "KB5035857", Source: "hotfix"},
	}
	if !reflect.DeepEqual(inv.Packages, want) {
		t.Errorf("packages:\n got %+v\nwant %+v", inv.Packages, want)
	}
	src := inv.UpdateSource
	if !src.UseWSUS || src.WSUSServer != "http://wsus01.corp.example:8530" || src.String() != "wsus:http://wsus01.corp.example:8530" ||
		!src.NoInternet || src.DefaultService != "Windows Server Update Service" || src.MicrosoftUpdateRegistered {
		t.Errorf("update source: %+v (%s)", src, src)
	}
}

// PowerShell 4 shapes: hotfixes is a single object, packages is wrapped in
// {"value":[...],"Count":1}.
func TestParseWindowsInventoryPS4Shapes(t *testing.T) {
	inv, err := ParseWindowsInventory(winFixture(t, "windows-2012r2-inventory.out"))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Package{
		{Name: "Notepad++ (64-bit x64)", Version: "8.6.4", Arch: "x64", Source: "registry"},
		{Name: "KB5034819", Source: "hotfix"},
	}
	if !reflect.DeepEqual(inv.Packages, want) {
		t.Errorf("got %+v", inv.Packages)
	}
	if inv.UpdateSource.UseWSUS || inv.UpdateSource.String() != "windows-update" {
		t.Errorf("update source: %+v", inv.UpdateSource)
	}
}

func TestParseWindowsUpdates2022(t *testing.T) {
	ups, err := ParseWindowsUpdates(winFixture(t, "windows-2022-updates.out"))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Update{
		{Name: "KB5035857", KB: "KB5035857", Security: true, Severity: "Critical", RebootLikely: true,
			Title: "2024-03 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5035857)"},
		{Name: "KB2267602", KB: "KB2267602",
			Title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.407.444.0)"},
		{Name: "KB5035604", KB: "KB5035604",
			Title: "2024-03 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Microsoft server operating system version 21H2 for x64 (KB5035604)"},
		{Name: "KB890830", KB: "KB890830", Security: true, RebootLikely: true,
			Title: "Windows Malicious Software Removal Tool x64 - v5.122 (KB890830)"},
	}
	if !reflect.DeepEqual(ups, want) {
		t.Errorf("got  %+v\nwant %+v", ups, want)
	}
}

func TestParseWindowsUpdatesSingleAndNone(t *testing.T) {
	ups, err := ParseWindowsUpdates(winFixture(t, "windows-2012r2-updates-single.out"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 1 || ups[0].KB != "KB5035885" || !ups[0].Security || ups[0].Severity != "Important" || !ups[0].RebootLikely {
		t.Errorf("got %+v", ups)
	}
	ups, err = ParseWindowsUpdates(winFixture(t, "windows-updates-none.out"))
	if err != nil || len(ups) != 0 {
		t.Errorf("none: %v %+v", err, ups)
	}
	if _, err := ParseWindowsUpdates([]byte("===PW-BEGIN===\n{\"resultCode\":4,\"updates\":null}\n===PW-END===")); err == nil {
		t.Error("failed search must be an error, not 'no updates'")
	}
}

func TestParseWindowsRebootState(t *testing.T) {
	need, reasons, err := ParseWindowsRebootState(winFixture(t, "windows-pendingreboot.out"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Windows Update: RebootRequired",
		"Windows Update Agent: SystemInfo.RebootRequired",
		"Session Manager: 2 PendingFileRenameOperations entries",
	}
	if !need || !reflect.DeepEqual(reasons, want) {
		t.Errorf("got %v %q", need, reasons)
	}
	need, reasons, err = ParseWindowsRebootState([]byte("===PW-BEGIN===\n{\"cbsRebootPending\":false,\"wuRebootRequired\":false,\"pendingFileRenames\":0,\"systemInfoRebootRequired\":false,\"systemInfoError\":\"Access is denied.\"}\n===PW-END==="))
	if err != nil || need || len(reasons) != 0 {
		t.Errorf("clean: %v %v %q", err, need, reasons)
	}
}

func TestParseWindowsInstallResult(t *testing.T) {
	res, err := ParseWindowsInstallResult(winFixture(t, "windows-install-result.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.RebootRequired || len(res.Installed) != 1 || res.Installed[0].KB != "KB5035857" {
		t.Errorf("installed: %+v", res)
	}
	if len(res.Failed) != 2 || res.Failed[0].KB != "KB5035604" || res.Failed[1].Name != "KB9999999" {
		t.Errorf("failed: %+v", res.Failed)
	}

	// PS4 shapes and a UTF-8 BOM.
	res, err = ParseWindowsInstallResult(winFixture(t, "windows-install-result-ps4.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Installed) != 1 || res.Installed[0].KB != "KB2267602" || len(res.Failed) != 0 || res.RebootRequired {
		t.Errorf("ps4: %+v", res)
	}

	res, err = ParseWindowsInstallResult([]byte(`{"installed":[],"failed":[],"notFound":[],"rebootRequired":false,"error":"Exception from HRESULT: 0x8024402C"}`))
	if err == nil {
		t.Errorf("worker error must surface: %+v", res)
	}

	// Every update failed: the job must not look like a success.
	res, err = ParseWindowsInstallResult([]byte(`{"installed":[],"failed":[{"title":"Update A","kbs":["1"],"error":"download failed"}],"notFound":[],"rebootRequired":false,"error":""}`))
	if err == nil || !strings.Contains(err.Error(), "Update A: download failed") || len(res.Failed) != 1 {
		t.Errorf("all failed: err %v, %+v", err, res)
	}
	// Nothing to do on this server is not a failure.
	if _, err = ParseWindowsInstallResult([]byte(`{"installed":[],"failed":[],"notFound":["KB1"],"rebootRequired":false,"error":""}`)); err != nil {
		t.Errorf("not found only: %v", err)
	}
}

func TestParseWindowsUpdatesNeedsMicrosoftUpdate(t *testing.T) {
	_, err := ParseWindowsUpdates([]byte("===PW-BEGIN===\n{\"needsMicrosoftUpdate\":true}\n===PW-END===\n"))
	if !errors.Is(err, ErrMicrosoftUpdateNotRegistered) {
		t.Fatalf("err = %v", err)
	}
}

// A dead Windows Update service and a search that could not reach its source
// are different problems, and the error says which one it is.
func TestWindowsUpdateFailureCause(t *testing.T) {
	for _, c := range []struct {
		name, hr, mode, cause string
	}{
		{"disabled service", "0x80070422", "Disabled", WUServiceUnavailable},
		{"would not start", "0x80080005", "Manual", WUServiceUnavailable},
		{"source timed out", "0x80072EE2", "Manual", WUSearchFailed},
		{"name not resolved", "0x8024402C", "Manual", WUSearchFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			ft := fake.New(transport.WinRM).On("Get-Service wuauserv", fake.Response{Stdout: c.mode})
			err := winSearchError(context.Background(), ft, fmt.Errorf("windows updates: exit code 1, no result: Exception from HRESULT: %s", c.hr))
			var we *WindowsUpdateError
			// Only a service that may still come up is worth another try.
			retry := c.cause == WUServiceUnavailable && c.mode != "Disabled"
			if !errors.As(err, &we) || we.Cause != c.cause || we.HResult != c.hr || we.NotReady() != retry {
				t.Fatalf("got %v, want cause %s", err, c.cause)
			}
		})
	}
}
