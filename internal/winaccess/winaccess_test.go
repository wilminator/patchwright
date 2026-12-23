package winaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pslint"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestScriptsPS4(t *testing.T) {
	entries, err := winFS.ReadDir("winscripts")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, _ := winFS.ReadFile("winscripts/" + e.Name())
		for _, p := range pslint.ScriptProblems(string(b)) {
			t.Errorf("%s: %s", e.Name(), p)
		}
	}
}

func TestHelperScriptsFitCommandLine(t *testing.T) {
	for _, name := range []string{"task-prepare", "task-start", "task-poll", "task-cleanup"} {
		s, err := psScript(name, map[string]string{"root": workRoot, "dir": workRoot + `\run-01234567`,
			"task": `\Patchwright\Remote access 01234567`, "script": workRoot + `\run-01234567\` + ScriptName})
		if err != nil {
			t.Fatal(err)
		}
		if line := transport.PowerShellCommandLine(transport.PreparePowerShell(s)); !transport.FitsCommandLine(line) {
			t.Errorf("%s: %d characters", name, len(line))
		}
	}
}

func pwshOrSkip(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	return bin
}

func runPwsh(t *testing.T, cmd string) string {
	t.Helper()
	dir := t.TempDir()
	c := exec.Command(pwshOrSkip(t), "-NoProfile", "-NonInteractive", "-Command", cmd)
	c.Dir = dir
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, stderr.String())
	}
	return string(out)
}

func TestScriptParses(t *testing.T) {
	bin := pwshOrSkip(t)
	f := t.TempDir() + "/" + ScriptName
	if err := writeFile(f, Script()); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-NoProfile", "-Command",
		`$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('`+f+`',[ref]$null,[ref]$e);$e.Count`).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Fatalf("parse errors: %s %v", out, err)
	}
}

// findingStatuses runs Get-PWFindings on recorded facts.
func findingStatuses(t *testing.T, facts, caKeys string) map[string]string {
	t.Helper()
	f := t.TempDir() + "/" + ScriptName
	if err := writeFile(f, Script()); err != nil {
		t.Fatal(err)
	}
	cmd := `. '` + f + `'; $script:CaKeys = '` + caKeys + `'; $facts = ConvertFrom-Json '` + facts + `' -AsHashtable; ` +
		`$facts.winrm = [hashtable]$facts.winrm; $facts.ssh = [hashtable]$facts.ssh; $facts.computer = [hashtable]$facts.computer; ` +
		`ConvertTo-Json -Compress @(Get-PWFindings $facts | ForEach-Object { @{ id = $_.id; status = $_.status } })`
	var list []struct{ ID, Status string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(runPwsh(t, cmd))), &list); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, x := range list {
		m[x.ID] = x.Status
	}
	return m
}

func TestFindings(t *testing.T) {
	bare := `{"computer":{"capability_install":true},"winrm":{"installed":true,"running":false,"start_type":"Manual","http":false,"https":false,"firewall":false},"ssh":{"installed":false}}`
	m := findingStatuses(t, bare, "")
	for id, want := range map[string]string{"winrm.service": "info", "winrm.listener": "info", "winrm.firewall": "info", "ssh.installed": "info"} {
		if m[id] != want {
			t.Errorf("%s = %q, want %q (%v)", id, m[id], want, m)
		}
	}
	ready := `{"computer":{"capability_install":true},"winrm":{"installed":true,"running":true,"start_type":"Auto","http":true,"https":false,"firewall":true},` +
		`"ssh":{"installed":true,"running":true,"start_type":"Auto","sshd_path":"C:\\x","firewall":true,"port":22,"ca_configured":true,"ca_file_present":true,"ca_matches":true,"ca_keys":1}}`
	m = findingStatuses(t, ready, "ssh-ed25519 AAAA")
	for _, id := range []string{"winrm.service", "winrm.listener", "winrm.firewall", "ssh.installed", "ssh.service", "ssh.firewall", "ssh.ca"} {
		if m[id] != "ok" {
			t.Errorf("%s = %q, want ok", id, m[id])
		}
	}
	stale := strings.Replace(ready, `"ca_matches":true`, `"ca_matches":false`, 1)
	if m = findingStatuses(t, stale, "ssh-ed25519 AAAA"); m["ssh.ca"] != "warn" {
		t.Errorf("stale CA = %q, want warn", m["ssh.ca"])
	}
}

func TestRemoveBlock(t *testing.T) {
	f := t.TempDir() + "/" + ScriptName
	if err := writeFile(f, Script()); err != nil {
		t.Fatal(err)
	}
	out := runPwsh(t, `. '`+f+`'; $r = Remove-PWBlock ("a`+"`r`n"+`# BEGIN patchwright-ssh-ca`+"`r`n"+`X`+"`r`n"+`# END patchwright-ssh-ca`+"`r`n"+`b"); $r.Replace("`+"`r`n"+`","|")`)
	if strings.TrimSpace(out) != "a|b" {
		t.Fatalf("got %q", out)
	}
}

func TestValidate(t *testing.T) {
	good := "https://example.com/OpenSSH.msi"
	sum := strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		in ConfigureInput
		ok bool
	}{
		"nothing":        {ConfigureInput{}, false},
		"openssh":        {ConfigureInput{OpenSSH: true}, true},
		"both ca":        {ConfigureInput{TrustCA: true, RemoveCA: true}, false},
		"msi http":       {ConfigureInput{OpenSSH: true, MsiURL: "http://x/y.msi", MsiSHA256: sum}, false},
		"msi no sum":     {ConfigureInput{OpenSSH: true, MsiURL: good}, false},
		"msi":            {ConfigureInput{OpenSSH: true, MsiURL: good, MsiSHA256: sum}, true},
		"bad fw address": {ConfigureInput{WinRM: true, FirewallRemoteAddress: []string{"1.2.3.4; calc"}}, false},
	} {
		if err := tc.in.validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func marker(v string) string { return "===PW-BEGIN===\n" + v + "\n===PW-END===\n" }

type pollTransport struct {
	*fake.Transport
	mu     sync.Mutex
	polls  int
	result string
}

func (p *pollTransport) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if strings.Contains(cmd.Script, "pw-remote-access: task-poll") {
		p.mu.Lock()
		p.polls++
		n := p.polls
		p.mu.Unlock()
		p.Transport.Commands = append(p.Transport.Commands, cmd)
		if n == 1 {
			return transport.Result{Stdout: []byte(marker(`{"done":false,"result":""}`))}, nil
		}
		js, _ := json.Marshal(map[string]any{"done": true, "result": p.result})
		return transport.Result{Stdout: []byte(marker(string(js)))}, nil
	}
	return p.Transport.Run(ctx, cmd)
}

func newPollTransport(kind transport.Kind, result string) *pollTransport {
	f := fake.New(kind)
	f.On("pw-remote-access: task-prepare", fake.Response{Stdout: marker(`{"dir":"x"}`)})
	f.On("pw-remote-access: task-start", fake.Response{Stdout: marker(`{"started":true}`)})
	f.On("pw-remote-access: task-cleanup", fake.Response{Stdout: marker(`{"ok":true}`)})
	return &pollTransport{Transport: f, result: result}
}

func noSleep(context.Context, time.Duration) error { return nil }

const sampleReport = "\xef\xbb\xbf" + `{"mode":"Configure","what_if":false,"error":"","computer":{"name":"SRV01","os":"Windows Server 2019"},` +
	`"findings":[{"id":"ssh.ca","area":"ssh","status":"ok","message":"m","fix":"","fixable":false}],` +
	`"actions":[{"action":"ssh.install","status":"done","detail":"Install OpenSSH Server"}],` +
	`"facts":{"winrm":{"installed":true,"running":true,"http":true},"ssh":{"installed":true,"running":true,"port":22}},` +
	`"summary":{"ok":1,"warn":0,"fail":0,"info":0,"healthy":true}}`

func TestRunnerRun(t *testing.T) {
	ft := newPollTransport(transport.RPC, sampleReport)
	rep, err := Runner{sleep: noSleep}.Run(context.Background(), ft, Options{Mode: ModeConfigure, OpenSSH: true, CAKeys: "ssh-ed25519 AAAA ca", OpenFirewall: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Computer.Name != "SRV01" || len(rep.Actions) != 1 || !rep.Facts.SSH.Installed {
		t.Fatalf("%+v", rep)
	}
	var script, params []byte
	for name, b := range ft.Files {
		switch {
		case strings.HasSuffix(name, `\`+ScriptName):
			script = b
		case strings.HasSuffix(name, `\params.json`):
			params = b
		}
	}
	if !bytes.HasPrefix(script, []byte("\xef\xbb\xbf")) {
		t.Fatal("script not uploaded with a BOM")
	}
	var p map[string]any
	if err := json.Unmarshal(params, &p); err != nil {
		t.Fatal(err)
	}
	if p["mode"] != "Configure" || p["openssh"] != true || p["ca_keys"] != "ssh-ed25519 AAAA ca" || p["out_file"] != "result.json" {
		t.Fatalf("params %v", p)
	}
}

func TestRunnerReportError(t *testing.T) {
	ft := newPollTransport(transport.WinRM, `{"error":"boom"}`)
	if _, err := (Runner{sleep: noSleep}).Run(context.Background(), ft, Options{}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}

// ---- API ----

type fakeConn struct {
	ft      transport.Transport
	probes  map[transport.Kind]error
	bootErr error
	probed  []transport.Kind
}

func (f *fakeConn) ConnectBootstrap(context.Context, int64) (transport.Transport, model.Server, error) {
	return f.ft, model.Server{}, f.bootErr
}

func (f *fakeConn) Probe(_ context.Context, _ int64, k transport.Kind, _ int, _ bool) error {
	f.probed = append(f.probed, k)
	return f.probes[k]
}

type srvs struct{}

func (srvs) GetServer(_ context.Context, id int64) (model.Server, error) {
	return model.Server{ID: id, Name: "s", Address: "10.0.0.5", OSFamily: "windows"}, nil
}

func apiFor(c *fakeConn, audit *[]model.AuditEntry) http.Handler {
	a := &API{Servers: srvs{}, Conn: c, Runner: Runner{sleep: noSleep},
		CAKeys: func(context.Context) (string, error) { return "ssh-ed25519 AAAA ca\n", nil },
		Audit:  func(_ context.Context, e model.AuditEntry) error { *audit = append(*audit, e); return nil }}
	mux := http.NewServeMux()
	a.Routes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Username: "adm", Roles: []model.Role{model.RoleAdmin}}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	})
}

func TestAPIConfigure(t *testing.T) {
	var audit []model.AuditEntry
	c := &fakeConn{ft: newPollTransport(transport.RPC, sampleReport), probes: map[transport.Kind]error{}}
	h := apiFor(c, &audit)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/servers/7/remote-access/configure",
		strings.NewReader(`{"openssh":true,"trust_ca":true,"open_firewall":true}`)))
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var res Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.TransportUsed != "rpc" || !res.SSH.OK || !res.WinRM.OK {
		t.Fatalf("%+v", res)
	}
	if len(audit) != 1 || audit[0].Action != "server.remote_access.configure" {
		t.Fatalf("audit %+v", audit)
	}
	pt := c.ft.(*pollTransport)
	for name, b := range pt.Files {
		if strings.HasSuffix(name, "params.json") && !strings.Contains(string(b), `"ca_keys":"ssh-ed25519 AAAA ca\n"`) {
			t.Fatalf("CA keys not passed: %s", b)
		}
	}
}

func TestAPIWhatIfDoesNotVerifyOrAudit(t *testing.T) {
	var audit []model.AuditEntry
	c := &fakeConn{ft: newPollTransport(transport.RPC, sampleReport)}
	rec := httptest.NewRecorder()
	apiFor(c, &audit).ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/servers/7/remote-access/configure", strings.NewReader(`{"winrm":true,"what_if":true}`)))
	if rec.Code != 200 || len(c.probed) != 0 || len(audit) != 0 {
		t.Fatalf("%d probes=%v audit=%v", rec.Code, c.probed, audit)
	}
}

func TestAPIUnreachable(t *testing.T) {
	var audit []model.AuditEntry
	c := &fakeConn{bootErr: context.DeadlineExceeded}
	rec := httptest.NewRecorder()
	apiFor(c, &audit).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/servers/7/remote-access", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "RPC") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }
