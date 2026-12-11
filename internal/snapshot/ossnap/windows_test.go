package ossnap

import (
	"context"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func ps(body string) fake.Response {
	return fake.Response{Stdout: "#< CLIXML\n" + psBegin + "\n" + body + "\n" + psEnd + "\n"}
}

const (
	winDetectClient     = `{"productType":1,"caption":"Microsoft Windows 11 Pro","systemDrive":"C:","restoreEnabled":true,"policyDisabled":false,"vss":true}`
	winDetectClientOff  = `{"productType":1,"caption":"Microsoft Windows 10 Pro","systemDrive":"C:","restoreEnabled":false,"policyDisabled":false,"vss":true}`
	winDetectClientGPO  = `{"productType":1,"caption":"Microsoft Windows 10 Enterprise","systemDrive":"C:","restoreEnabled":false,"policyDisabled":true,"vss":true}`
	winDetectServer2022 = `{"productType":3,"caption":"Microsoft Windows Server 2022 Standard","systemDrive":"C:","restoreEnabled":false,"policyDisabled":false,"vss":true}`
)

func winHost(detect string) *fake.Transport {
	return fake.New(transport.WinRM).
		On("pw-ossnap: detect", ps(detect)).
		On("pw-ossnap: bootid", ps(`{"boot":"20261210080000.500000+000"}`))
}

func TestWindowsCapabilities(t *testing.T) {
	p := newProvider(nil, Settings{})
	for _, tc := range []struct {
		name, detect string
		s            Settings
		want         string
	}{
		{"client with System Protection", winDetectClient, Settings{}, "restore_point,kb_uninstall"},
		{"client, protection off", winDetectClientOff, Settings{}, "kb_uninstall"},
		{"client, protection off but enable setting", winDetectClientOff, Settings{EnableSystemProtection: true}, "restore_point,kb_uninstall"},
		{"client, disabled by GPO", winDetectClientGPO, Settings{EnableSystemProtection: true}, "kb_uninstall"},
		{"server", winDetectServer2022, Settings{}, "kb_uninstall"},
		{"server, package rollback disabled", winDetectServer2022, Settings{DisablePackageRollback: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.Settings = tc.s.withDefaults()
			f, err := detectWindows(context.Background(), winHost(tc.detect))
			if err != nil {
				t.Fatal(err)
			}
			c := p.winCapabilities(f)
			var got []string
			for _, m := range c.Methods {
				got = append(got, string(m.Method))
			}
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("got %v want %s (notes %v)", got, tc.want, c.Notes)
			}
			if tc.want == "kb_uninstall" && (c.Best.FullRollback || len(c.Notes) == 0) {
				t.Fatalf("kb_uninstall must not claim full rollback and must explain: %+v %v", c.Best, c.Notes)
			}
		})
	}
}

func TestRestorePointLifecycle(t *testing.T) {
	before := winHost(winDetectClient).
		On("pw-ossnap: restore-create", ps(`{"sequence":57}`)).
		On("pw-ossnap: task-prepare", ps(`{"dir":"x"}`)).
		On("pw-ossnap: task-start", ps(`{"task":"x","started":true}`))
	after := fake.New(transport.WinRM).
		On("pw-ossnap: bootid", ps(`{"boot":"20261211030000.500000+000"}`)).
		On("pw-ossnap: restore-verify", ps(`{"status":1}`)).
		On("pw-ossnap: task-cleanup", ps(`{"ok":true}`))
	conn := &fakeConn{srv: windowsSrv(), before: before, after: after, rebootMarker: "pw-ossnap: task-start"}
	p := newProvider(conn, Settings{})

	ref := takeSnapshot(t, p)
	if ref.ID != "57" || method(ref) != MethodRestorePoint || ref.Extra["os_family"] != "windows" {
		t.Fatalf("ref %+v", ref)
	}
	if err := p.Revert(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	worker := `C:\ProgramData\Patchwright\ossnap-pw-5-db1-20261211T000000Z\restore-worker.ps1`
	if !strings.Contains(string(before.Files[worker]), "Restore-Computer") {
		t.Fatalf("worker not uploaded: %v", keys(before.Files))
	}
	// Restore-Computer restarts by itself: no extra restart command.
	if ran(before, "pw-ossnap: restart") || !ran(after, "pw-ossnap: task-cleanup") {
		t.Fatal(scripts(before))
	}
	if err := p.Delete(context.Background(), ref); err != nil {
		t.Fatal(err) // Windows ages restore points out itself
	}
}

func TestRestorePointFailures(t *testing.T) {
	ref := snapshot.SnapshotRef{Kind: Kind, VM: snapshot.VMRef{ID: "7"}, ID: "57", Name: "pw-1",
		Extra: map[string]string{"method": "restore_point", "os_family": "windows"}}

	// Windows rolled the restore back after the restart.
	before := winHost(winDetectClient).
		On("pw-ossnap: task-prepare", ps(`{}`)).
		On("pw-ossnap: task-start", ps(`{}`))
	after := fake.New(transport.WinRM).
		On("pw-ossnap: bootid", ps(`{"boot":"new"}`)).
		On("pw-ossnap: restore-verify", ps(`{"status":0}`)).
		On("pw-ossnap: task-cleanup", ps(`{}`))
	p := newProvider(&fakeConn{srv: windowsSrv(), before: before, after: after, rebootMarker: "pw-ossnap: task-start"}, Settings{})
	if err := p.Revert(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("got %v", err)
	}

	// Restore-Computer threw before restarting: stop waiting at once.
	host := winHost(winDetectClient).
		On("pw-ossnap: task-prepare", ps(`{}`)).
		On("pw-ossnap: task-start", ps(`{}`)).
		On("pw-ossnap: task-poll", ps(`{"done":true,"result":"{\"error\":\"System Restore is disabled\"}"}`))
	p = newProvider(&fakeConn{srv: windowsSrv(), before: host}, Settings{})
	if err := p.Revert(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "System Restore is disabled") {
		t.Fatalf("got %v", err)
	}
}

func TestKBUninstallLifecycle(t *testing.T) {
	before := winHost(winDetectServer2022).
		On("pw-ossnap: kb-list", ps(`{"kbs":["KB5031364","KB5032198"],"shadowId":"{AAAA-1}"}`)).
		On("pw-ossnap: task-prepare", ps(`{}`)).
		On("pw-ossnap: task-start", ps(`{}`)).
		On("pw-ossnap: task-poll", ps(`{"done":true,"result":"{\"results\":[{\"kb\":\"KB5034439\",\"exitCode\":3010},{\"kb\":\"KB5034440\",\"exitCode\":87}]}"}`)).
		On("pw-ossnap: task-cleanup", ps(`{}`)).
		On("pw-ossnap: restart", ps(`{"exitCode":0}`))
	after := fake.New(transport.WinRM).
		On("pw-ossnap: bootid", ps(`{"boot":"new"}`)).
		On("pw-ossnap: vss-delete", ps(`{"deleted":true}`))
	p := newProvider(&fakeConn{srv: windowsSrv(), before: before, after: after, rebootMarker: "pw-ossnap: restart"}, Settings{WindowsVSS: true})

	ref := takeSnapshot(t, p)
	if method(ref) != MethodKBUninstall || ref.Extra["kbs"] != "KB5031364,KB5032198" || ref.Extra["vss_shadow_id"] != "{AAAA-1}" || ref.Extra["full_rollback"] != "false" {
		t.Fatalf("ref %+v", ref)
	}
	// 3010 needs a restart; the KB that wusa refused (87) is reported
	// after the restart, so the host is not left un-restarted.
	err := p.Revert(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "KB5034440 (wusa exit 87)") || strings.Contains(err.Error(), "KB5034439") {
		t.Fatalf("got %v", err)
	}
	if !ran(before, "pw-ossnap: restart") {
		t.Fatal("no restart after 3010")
	}
	if !strings.Contains(string(before.Files[`C:\ProgramData\Patchwright\ossnap-pw-5-db1-20261211T000000Z\params.json`]), "KB5032198") {
		t.Fatal("baseline not uploaded")
	}
	if err := p.Delete(context.Background(), ref); err != nil || !ran(after, "pw-ossnap: vss-delete") {
		t.Fatal(err)
	}
}

func TestParseKBResults(t *testing.T) {
	failed, reboot, err := parseKBResults("\ufeff{\"results\":[{\"kb\":\"KB1\",\"exitCode\":0},{\"kb\":\"KB2\",\"exitCode\":2359303}]}")
	if err != nil || failed != nil || reboot {
		t.Fatal(failed, reboot, err)
	}
	if _, _, err := parseKBResults(`{"error":"Access denied"}`); err == nil {
		t.Fatal("worker error lost")
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The embedded scripts must run on Windows PowerShell 4.0 (Server 2012 R2)
// and stay ASCII (a BOM-less .ps1 is read in the ANSI code page).
func TestScriptsArePowerShell4Compatible(t *testing.T) {
	files, err := fs.Glob(winFS, "winscripts/*.ps1")
	if err != nil || len(files) < 10 {
		t.Fatalf("embedded scripts: %v %v", files, err)
	}
	for _, f := range files {
		b, _ := winFS.ReadFile(f)
		for _, problem := range osdriver.PowerShell4Problems(string(b)) {
			t.Errorf("%s: %s", f, problem)
		}
		if regexp.MustCompile(`(?m)@["']\s*$`).Match(b) {
			t.Errorf("%s: no here-strings", f)
		}
		for i, r := range string(b) {
			if r > 127 {
				t.Errorf("%s: non-ASCII %q at %d", f, r, i)
				break
			}
		}
	}
}

// -EncodedCommand is UTF-16 then base64 (about 2.7x); over SSH, cmd.exe
// caps a command line at 8191 characters.
func TestScriptsFitOnCommandLine(t *testing.T) {
	files, _ := fs.Glob(winFS, "winscripts/*.ps1")
	for _, f := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(f, "winscripts/"), ".ps1")
		if name == "common" || strings.HasSuffix(name, "-worker") {
			continue // common is part of every script; workers are uploaded files
		}
		s, err := psScript(name, map[string]any{"dir": `C:\ProgramData\Patchwright\ossnap-pw-123456-some-long-hostname-name-20261211T000000Z`, "kbs": []string{"KB5034439"}})
		if err != nil {
			t.Fatal(err)
		}
		if n := (len(s)*2 + 2) / 3 * 4; n > 7800 {
			t.Errorf("%s: encoded command is %d chars", name, n)
		}
	}
}
