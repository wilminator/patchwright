package winrmhttps

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pslint"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// ---- the PowerShell itself ----

// Every script must run on Windows PowerShell 4.0 (Server 2012 R2). The
// helpers are compacted and sent as -EncodedCommand; the tool is uploaded
// as a file, but is held to the same rules so it can be pasted anywhere.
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

// Helper scripts must fit cmd.exe's command line once encoded.
func TestHelperScriptsFitCommandLine(t *testing.T) {
	for _, name := range []string{"task-prepare", "task-start", "task-poll", "task-cleanup"} {
		s, err := psScript(name, map[string]string{"root": workRoot, "dir": workRoot + `\run-01234567`,
			"task": `\Patchwright\WinRM HTTPS 01234567`, "script": workRoot + `\run-01234567\winrm-https.ps1`})
		if err != nil {
			t.Fatal(err)
		}
		if line := transport.PowerShellCommandLine(transport.PreparePowerShell(s)); !transport.FitsCommandLine(line) {
			t.Errorf("%s: %d characters", name, len(line))
		}
	}
}

// pwsh runs the tool's pure functions (evaluation, what-if planning) on
// Linux. CI may not have PowerShell; the test is skipped there.
func pwsh(t *testing.T, args ...string) []byte {
	t.Helper()
	bin, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	cmd := exec.Command(bin, append([]string{"-NoProfile", "-NonInteractive", "-File"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pwsh %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

func TestScriptParses(t *testing.T) {
	bin, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	path, _ := filepath.Abs("winscripts/winrm-https.ps1")
	out, err := exec.Command(bin, "-NoProfile", "-Command",
		`$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('`+path+`',[ref]$t,[ref]$e);$e|%{$_.ToString()}`).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("%v\n%s", err, out)
	}
}

type evalOut struct {
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
}

func evaluate(t *testing.T, facts string) evalOut {
	out := pwsh(t, "testdata/findings.ps1", "-Script", "winscripts/winrm-https.ps1",
		"-FactsFile", "testdata/"+facts, "-Now", "2026-12-11T00:00:00Z")
	var v evalOut
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return v
}

func statusOf(fs []Finding) map[string]Finding {
	m := map[string]Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func TestFindings(t *testing.T) {
	type want struct{ status, source string }
	cases := []struct {
		facts   string
		healthy bool
		want    map[string]want
		absent  []string
	}{
		{"facts-healthy.json", true, map[string]want{
			"listener.https": {"ok", "local"},
			"listener.http":  {"info", "gpo"},
			"cert.valid":     {"ok", ""},
			"firewall.allow": {"ok", "gpo"},
			"autoenroll":     {"ok", "gpo"},
			"renewal.task":   {"ok", "local"},
		}, []string{"cert.newer", "auth.basic", "http.binding"}},
		{"facts-fresh.json", false, map[string]want{
			"names.ip":       {"warn", ""},
			"service":        {"fail", "local"},
			"listener.https": {"fail", "local"},
			"cert.candidate": {"ok", ""},
			"cert.cn_only":   {"info", ""},
			// GPO switched off local firewall rules: only a GPO rule helps.
			"firewall.allow": {"fail", "gpo"},
			"autoenroll":     {"info", "default"},
		}, []string{"port.listening"}},
		{"facts-broken.json", false, map[string]want{
			"winrs.shell":         {"fail", "gpo"},
			"cert.bound":          {"fail", ""},
			"auth.negotiate":      {"fail", "gpo"},
			"auth.basic":          {"warn", "gpo"},
			"auth.unencrypted":    {"warn", "local"},
			"auth.cbt":            {"warn", "local"},
			"firewall.block":      {"fail", "gpo"},
			"autoenroll":          {"warn", "gpo"},
			"client.trustedhosts": {"info", "gpo"},
		}, []string{"firewall.allow"}},
	}
	for _, c := range cases {
		t.Run(c.facts, func(t *testing.T) {
			v := evaluate(t, c.facts)
			if v.Summary.Healthy != c.healthy {
				t.Errorf("healthy = %v, summary %+v", v.Summary.Healthy, v.Summary)
			}
			got := statusOf(v.Findings)
			for id, w := range c.want {
				f, ok := got[id]
				if !ok {
					t.Errorf("%s: missing", id)
					continue
				}
				if f.Status != w.status || f.Source != w.source {
					t.Errorf("%s: got %s/%s, want %s/%s (%s)", id, f.Status, f.Source, w.status, w.source, f.Message)
				}
			}
			for _, id := range c.absent {
				if f, ok := got[id]; ok {
					t.Errorf("%s: unexpected: %s", id, f.Message)
				}
			}
			// Group Policy settings are never offered as locally fixable.
			for _, f := range v.Findings {
				if f.Source == "gpo" && f.Fixable {
					t.Errorf("%s: gpo-owned but fixable", f.ID)
				}
			}
		})
	}
}

func TestConfigureWhatIf(t *testing.T) {
	cases := []struct {
		facts, opts string
		want        map[string]string // action -> status
		err         string
	}{
		{"facts-fresh.json", `{"open_firewall":true}`, map[string]string{
			"service.start": "whatif", "cert.select": "chosen", "listener.create": "whatif", "firewall": "blocked"}, ""},
		{"facts-broken.json", `{"open_firewall":true,"harden_auth":true}`, map[string]string{
			"blocked.winrs.shell": "blocked", "blocked.auth.negotiate": "blocked", "listener.update": "whatif",
			"auth.allowUnencrypted": "whatif", "auth.basic": "blocked", "firewall": "blocked"}, ""},
		{"facts-healthy.json", `{"install_renewal_task":true}`, map[string]string{
			"listener": "unchanged", "renewal.install": "whatif"}, ""},
		{"facts-broken.json", `{"mode":"Rebind"}`, map[string]string{"listener.update": "whatif"}, ""},
		// A certificate with the name only in the CN is refused.
		{"facts-fresh.json", `{"thumbprint":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}`, nil, "do not cover"},
	}
	for _, c := range cases {
		t.Run(c.facts+c.opts, func(t *testing.T) {
			out := pwsh(t, "testdata/configure.ps1", "-Script", "winscripts/winrm-https.ps1",
				"-FactsFile", "testdata/"+c.facts, "-OptionsJson", c.opts)
			var v struct {
				Actions []Action `json:"actions"`
				Error   string   `json:"error"`
			}
			if err := json.Unmarshal(out, &v); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if c.err != "" {
				if !strings.Contains(v.Error, c.err) {
					t.Fatalf("error %q, want %q", v.Error, c.err)
				}
				return
			}
			if v.Error != "" {
				t.Fatal(v.Error)
			}
			got := map[string]string{}
			for _, a := range v.Actions {
				got[a.Action] = a.Status
				if a.Status == "done" {
					t.Errorf("what-if made a change: %+v", a)
				}
			}
			for a, s := range c.want {
				if got[a] != s {
					t.Errorf("%s: got %q, want %q (all: %v)", a, got[a], s, got)
				}
			}
		})
	}
}

// ---- report parsing ----

const sampleReport = `{"tool":"patchwright-winrm-https","tool_version":"1","mode":"Check","what_if":false,"error":"",
"computer":{"name":"SRV01","fqdn":"srv01.corp.example.com","part_of_domain":true,"product_type":3,"ps_version":"4.0"},
"names":["srv01.corp.example.com"],"port":5986,
"findings":[{"id":"listener.https","area":"listener","status":"ok","source":"local","message":"m","fix":"","fixable":false}],
"actions":[],"summary":{"ok":1,"warn":0,"fail":0,"info":0,"healthy":true},
"facts":{"certificates":[{"thumbprint":"AA","subject":"CN=x","dnsNames":"srv01.corp.example.com","notAfter":"2027-06-01T00:00:00Z","hasPrivateKey":true,"serverAuth":true}],
"listeners":[{"address":"*","transport":"HTTPS","port":5986,"hostname":"srv01","enabled":true,"thumbprint":"AA","source":""}]}}`

func TestParseReport(t *testing.T) {
	r, err := ParseReport([]byte("\xef\xbb\xbf" + sampleReport))
	if err != nil {
		t.Fatal(err)
	}
	if r.Computer.FQDN != "srv01.corp.example.com" || !r.Computer.PartOfDomain || !r.Summary.Healthy {
		t.Fatalf("%+v", r)
	}
	// A one-element array serialized as a scalar by Windows PowerShell.
	if len(r.Certificates) != 1 || len(r.Certificates[0].DNSNames) != 1 || r.Certificates[0].DNSNames[0] != "srv01.corp.example.com" {
		t.Fatalf("%+v", r.Certificates)
	}
	if len(r.Listeners) != 1 || r.Listeners[0].Thumbprint != "AA" {
		t.Fatalf("%+v", r.Listeners)
	}
	if f, ok := r.Finding("listener.https"); !ok || f.Status != "ok" {
		t.Fatal(f)
	}
	if _, err := ParseReport([]byte(`{"tool":"other"}`)); err == nil {
		t.Fatal("foreign JSON accepted")
	}
}

// ---- running through a transport ----

func marker(v string) string { return "===PW-BEGIN===\n" + v + "\n===PW-END===\n" }

// pollTransport answers the helper scripts; the first poll is "not done".
type pollTransport struct {
	*fake.Transport
	mu     sync.Mutex
	polls  int
	result string
}

func (p *pollTransport) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if strings.Contains(cmd.Script, "pw-winrm-https: task-poll") {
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

func newPollTransport(result string) *pollTransport {
	f := fake.New(transport.WinRM)
	f.On("pw-winrm-https: task-prepare", fake.Response{Stdout: marker(`{"dir":"x"}`)})
	f.On("pw-winrm-https: task-start", fake.Response{Stdout: marker(`{"started":true}`)})
	f.On("pw-winrm-https: task-cleanup", fake.Response{Stdout: marker(`{"ok":true}`)})
	return &pollTransport{Transport: f, result: result}
}

func noSleep(context.Context, time.Duration) error { return nil }

func TestRunnerRun(t *testing.T) {
	ft := newPollTransport(sampleReport)
	r := Runner{sleep: noSleep}
	rep, err := r.Run(context.Background(), ft, Options{Mode: ModeConfigure, Port: 5986, Hostname: []string{"srv01.corp.example.com"}, OpenFirewall: true, WhatIf: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Computer.Name != "SRV01" {
		t.Fatalf("%+v", rep)
	}
	var script, params []byte
	for name, b := range ft.Files {
		switch {
		case strings.HasSuffix(name, `\winrm-https.ps1`) && strings.HasPrefix(name, workRoot+`\run-`):
			script = b
		case strings.HasSuffix(name, `\params.json`):
			params = b
		}
	}
	if !bytes.HasPrefix(script, []byte("\xef\xbb\xbf")) || !bytes.Contains(script, []byte("function Get-PWFindings")) {
		t.Fatal("script not uploaded with a BOM")
	}
	var p map[string]any
	if err := json.Unmarshal(params, &p); err != nil {
		t.Fatal(err)
	}
	if p["mode"] != "Configure" || p["open_firewall"] != true || p["what_if"] != true || p["out_file"] != "result.json" {
		t.Fatalf("params %v", p)
	}
	var names []string
	for _, c := range ft.Commands {
		names = append(names, strings.TrimPrefix(strings.SplitN(c.Script, "\n", 2)[0], "# pw-winrm-https: "))
	}
	if got := strings.Join(names, ","); got != "task-prepare,task-start,task-poll,task-poll,task-cleanup" {
		t.Fatalf("commands %s", got)
	}
}

func TestRunnerReportError(t *testing.T) {
	bad := strings.Replace(sampleReport, `"error":""`, `"error":"Access is denied"`, 1)
	_, err := Runner{sleep: noSleep}.Run(context.Background(), newPollTransport(bad), Options{})
	if err == nil || !strings.Contains(err.Error(), "Access is denied") {
		t.Fatal(err)
	}
}

func TestRunnerTimeout(t *testing.T) {
	f := fake.New(transport.WinRM)
	f.On("pw-winrm-https: task-poll", fake.Response{Stdout: marker(`{"done":false,"result":""}`)})
	f.On("pw-winrm-https:", fake.Response{Stdout: marker(`{}`)})
	_, err := Runner{sleep: noSleep, Timeout: time.Nanosecond}.Run(context.Background(), f, Options{})
	if err == nil || !strings.Contains(err.Error(), "no result") {
		t.Fatal(err)
	}
	if !strings.Contains(f.Commands[len(f.Commands)-1].Script, "task-cleanup") {
		t.Fatal("no cleanup after timeout")
	}
}

// ---- TLS probe ----

func tlsServer(t *testing.T) (*httptest.Server, string, int) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	host, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	return ts, host, p
}

func TestProbeTLS(t *testing.T) {
	ts, host, port := tlsServer(t)
	now := time.Now()

	untrusted := probeTLS(context.Background(), host, port, x509.NewCertPool(), now)
	if !untrusted.Reachable || untrusted.Trusted || untrusted.TrustError == "" || !untrusted.NameMatch || untrusted.OK() {
		t.Fatalf("%+v", untrusted)
	}
	if len(untrusted.Thumbprint) != 40 || untrusted.Thumbprint != strings.ToUpper(untrusted.Thumbprint) {
		t.Fatal(untrusted.Thumbprint)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ok := probeTLS(context.Background(), host, port, roots, now)
	if !ok.OK() {
		t.Fatalf("%+v", ok)
	}
	// httptest's certificate is for example.com and loopback IPs only.
	wrong := probeTLS(context.Background(), "localhost", port, roots, now)
	if wrong.Reachable && (wrong.NameMatch || wrong.NameError == "") {
		t.Fatalf("%+v", wrong)
	}
	if late := probeTLS(context.Background(), host, port, roots, now.AddDate(100, 0, 0)); !late.Expired || late.OK() {
		t.Fatalf("%+v", late)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if down := probeTLS(context.Background(), "127.0.0.1", closed, nil, now); down.Reachable || down.Error == "" {
		t.Fatalf("%+v", down)
	}
}

// ---- advice ----

func adviceText(a []Advice) string {
	var s []string
	for _, x := range a {
		s = append(s, x.Level+": "+x.Message)
	}
	return strings.Join(s, "\n")
}

func TestAdvise(t *testing.T) {
	healthy, _ := ParseReport([]byte(sampleReport))
	good := TLSProbe{Address: "srv01", Port: 5986, Reachable: true, Trusted: true, NameMatch: true, Thumbprint: "AA"}

	cases := []struct {
		name string
		res  Result
		want []string
	}{
		{"ready to switch", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, OK: true}},
			[]string{"ok: Patchwright can log on over HTTPS on port 5986. Switch"}},
		{"already https", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, OK: true}, Patchwright: ServerSettings{UsesHTTPS: true}},
			[]string{"already uses it"}},
		{"insecure no longer needed", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, OK: true}, Patchwright: ServerSettings{WinRMInsecure: true}},
			[]string{"turn off \"Skip TLS verification\""}},
		{"unreachable but configured", Result{Report: healthy, TLS: &TLSProbe{Address: "srv01", Port: 5986, Error: "i/o timeout"}},
			[]string{"fail: The listener is configured, but Patchwright cannot connect"}},
		{"untrusted CA", Result{Report: healthy, TLS: &TLSProbe{Reachable: true, NameMatch: true, Thumbprint: "AA", Issuer: "CN=Corp CA", TrustError: "unknown authority"}},
			[]string{"SSL_CERT_DIR"}},
		{"self-signed", Result{Report: healthy, TLS: &TLSProbe{Reachable: true, NameMatch: true, SelfSigned: true, Thumbprint: "AA"}},
			[]string{"self-signed"}},
		{"name mismatch", Result{Report: healthy, TLS: &TLSProbe{Address: "10.0.0.5", Reachable: true, Trusted: true, DNSNames: []string{"srv01.corp"}, NameError: "x", Thumbprint: "AA"}},
			[]string{"does not cover \"10.0.0.5\"", "srv01.corp"}},
		{"other cert on port", Result{Report: healthy, TLS: &TLSProbe{Port: 5986, Reachable: true, Trusted: true, NameMatch: true, Thumbprint: "BB"}},
			[]string{"Something else answers"}},
		{"401", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, Error: "http response error: 401 - invalid content type"}},
			[]string{"channel binding"}},
		{"ssh key credential", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, Error: `connect srv01: credential "lab-ssh-win" stores no password, which WinRM needs`}},
			[]string{"has no password", "WinRM password, Kerberos or gMSA"}},
		{"older wording", Result{Report: healthy, TLS: &good, Login: Login{Tested: true, Error: `connect srv01: winrm: credential kind "ssh_key" cannot be used for winrm`}},
			[]string{"has no password"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := adviceText(advise(c.res))
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in:\n%s", w, got)
				}
			}
		})
	}
	failing := healthy
	failing.Summary = Summary{Fail: 2}
	failing.Findings = []Finding{{ID: "service", Status: "fail", Fixable: true}, {ID: "winrs.shell", Status: "fail", Source: "gpo"}}
	if got := adviceText(advise(Result{Report: failing})); !strings.Contains(got, "2 check(s) failed on the server; Configure can fix 1") {
		t.Fatal(got)
	}
}

// ---- HTTP API ----

type stubServers map[int64]model.Server

func (s stubServers) GetServer(_ context.Context, id int64) (model.Server, error) {
	if srv, ok := s[id]; ok {
		return srv, nil
	}
	return model.Server{}, store.ErrNotFound
}

type stubConn struct {
	t        transport.Transport
	err      error
	loginErr error
	logins   []string
}

func (c *stubConn) Connect(_ context.Context, id int64) (transport.Transport, model.Server, error) {
	return c.t, model.Server{ID: id}, c.err
}

func (c *stubConn) LoginHTTPS(_ context.Context, _ int64, port int, insecure bool) error {
	c.logins = append(c.logins, strconv.Itoa(port)+"/"+strconv.FormatBool(insecure))
	return c.loginErr
}

func TestAPI(t *testing.T) {
	ts, host, port := tlsServer(t)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	win := model.Server{ID: 7, Address: host, Port: port, Transports: []string{"winrm"}, WinRMHTTPS: true, OSFamily: "windows", GroupIDs: []int64{3}}
	linux := model.Server{ID: 8, Address: host, OSFamily: "linux"}
	conn := &stubConn{}
	var audits []model.AuditEntry
	a := &API{Servers: stubServers{7: win, 8: linux}, Conn: conn, Roots: roots,
		Audit:  func(_ context.Context, e model.AuditEntry) error { audits = append(audits, e); return nil },
		Runner: Runner{sleep: noSleep}}
	mux := http.NewServeMux()
	a.Routes(mux)

	call := func(p auth.Principal, method, path, body string) *httptest.ResponseRecorder {
		conn.t = newPollTransport(sampleReport)
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(auth.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	op := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{3: model.RoleOperator}}
	admin := auth.Principal{Username: "adm", GroupRoles: map[int64]model.Role{3: model.RoleAdmin}}

	rec := call(op, "GET", "/api/v1/servers/7/winrm-https", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var res Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	// The server's own port is checked because WinRM HTTPS is its first transport.
	if res.Port != port || res.TLS == nil || !res.TLS.OK() || !res.Login.OK || !res.Ready || !res.Patchwright.UsesHTTPS || res.TransportUsed != "winrm (https)" {
		t.Fatalf("%+v", res)
	}
	if len(conn.logins) != 1 || conn.logins[0] != strconv.Itoa(port)+"/false" {
		t.Fatal(conn.logins)
	}

	// Operators may check but not configure; viewers may not even check.
	if rec := call(op, "POST", "/api/v1/servers/7/winrm-https/configure", `{}`); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if rec := call(auth.Principal{GroupRoles: map[int64]model.Role{3: model.RoleViewer}}, "GET", "/api/v1/servers/7/winrm-https", ""); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if rec := call(auth.Principal{GroupRoles: map[int64]model.Role{4: model.RoleAdmin}}, "GET", "/api/v1/servers/7/winrm-https", ""); rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
	if rec := call(auth.Principal{Roles: []model.Role{model.RoleAdmin}}, "GET", "/api/v1/servers/8/winrm-https", ""); rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code)
	}
	if rec := call(admin, "POST", "/api/v1/servers/7/winrm-https/configure", `{"thumbprint":"xyz"}`); rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code)
	}
	if rec := call(admin, "POST", "/api/v1/servers/7/winrm-https/configure", `{"firewall_remote_address":["10.0.5.0/24","LocalSubnet","10.0.0.1-10.0.0.9","evil;cmd"]}`); rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code, rec.Body)
	}

	// A preview is not audited; a real run is.
	if rec := call(admin, "POST", "/api/v1/servers/7/winrm-https/configure", `{"what_if":true,"open_firewall":true}`); rec.Code != http.StatusOK || len(audits) != 0 {
		t.Fatal(rec.Code, rec.Body, audits)
	}
	if rec := call(admin, "POST", "/api/v1/servers/7/winrm-https/configure", `{"open_firewall":true,"firewall_remote_address":["10.0.5.0/24"]}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	if len(audits) != 1 || audits[0].Action != "server.winrm_https.configure" || audits[0].Target != "server:7" || audits[0].Actor != "adm" ||
		!strings.Contains(string(audits[0].Details), "10.0.5.0/24") {
		t.Fatalf("%+v", audits)
	}

	// Unreachable server: 502 that points at the standalone script.
	conn.err = errors.New("connect: refused")
	rec = call(op, "GET", "/api/v1/servers/7/winrm-https", "")
	conn.err = nil
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "download the script") {
		t.Fatal(rec.Code, rec.Body)
	}

	// The standalone script.
	rec = call(auth.Principal{Roles: []model.Role{model.RoleViewer}}, "GET", "/api/v1/winrm-https/script", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), ScriptName) || !strings.Contains(rec.Body.String(), "Invoke-PWMain") {
		t.Fatal(rec.Code)
	}
}
