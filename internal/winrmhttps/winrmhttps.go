// Package winrmhttps checks and configures WinRM over HTTPS on Windows
// servers (docs/clients/winrm-https.md).
//
// The work is done by one PowerShell script, winscripts/winrm-https.ps1,
// which is also offered as a download so admins can run exactly the same
// checks by hand, from a GPO startup script, or on a machine Patchwright
// cannot reach yet. The script:
//
//   - collects facts: WinRM service, listeners, service/auth settings,
//     certificates, the http.sys TLS binding, firewall rules and profiles,
//     autoenrollment and the WinRM/WinRS policy registry keys;
//   - turns them into findings (ok/warn/fail/info), each saying where the
//     value came from (gpo, local, default) and how to fix it;
//   - in Configure mode, makes the local changes that are missing and
//     leaves anything Group Policy owns alone (a local change would be
//     ignored or reverted at the next policy refresh).
//
// From Patchwright the script runs as SYSTEM through a one-shot scheduled
// task, over whatever transport already works for the server (WinRM over
// HTTP, SSH, ...). The Go side adds what only the client can know: a TLS
// probe of the listener from Patchwright's own network position, and a
// real WinRM login over HTTPS with the server's credential (see api.go).
package winrmhttps

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

//go:embed winscripts/*.ps1
var winFS embed.FS

// ScriptName is the file name the standalone tool is downloaded as.
const ScriptName = "winrm-https.ps1"

// Script returns the standalone tool (winrm-https.ps1).
func Script() []byte {
	b, err := winFS.ReadFile("winscripts/" + ScriptName)
	if err != nil {
		panic(err) // embedded at build time; cannot happen
	}
	return b
}

// Mode selects what the tool does.
type Mode string

const (
	ModeCheck     Mode = "Check"     // read only
	ModeConfigure Mode = "Configure" // make missing local changes
)

// Options are the tool's parameters, written to params.json for the
// scheduled task. The JSON names match Read-PWParamsFile in the script.
type Options struct {
	Mode     Mode     `json:"mode"`
	Port     int      `json:"port,omitempty"`     // 0 = 5986
	Hostname []string `json:"hostname,omitempty"` // names clients use; default FQDN

	// Configure only.
	Thumbprint            string   `json:"thumbprint,omitempty"`
	CreateSelfSigned      bool     `json:"create_self_signed,omitempty"`
	OpenFirewall          bool     `json:"open_firewall,omitempty"`
	FirewallRemoteAddress []string `json:"firewall_remote_address,omitempty"`
	HardenAuth            bool     `json:"harden_auth,omitempty"`
	InstallRenewalTask    bool     `json:"install_renewal_task,omitempty"`
	RemoveRenewalTask     bool     `json:"remove_renewal_task,omitempty"`
	WhatIf                bool     `json:"what_if,omitempty"`

	OutFile string `json:"out_file"` // set by Run
}

// Finding is one check result.
type Finding struct {
	ID      string `json:"id"`
	Area    string `json:"area"`   // service, listener, certificate, auth, firewall, policy, tool
	Status  string `json:"status"` // ok, warn, fail, info
	Source  string `json:"source"` // gpo, local, default, compatibility, "" (not a setting)
	Message string `json:"message"`
	Fix     string `json:"fix"`
	Fixable bool   `json:"fixable"` // Configure can fix it locally
}

// Action is one change Configure made, would make (what_if) or refused.
type Action struct {
	Action string `json:"action"`
	Status string `json:"status"` // done, whatif, chosen, unchanged, skipped, blocked, failed
	Detail string `json:"detail"`
}

// Summary counts findings by status.
type Summary struct {
	OK      int  `json:"ok"`
	Warn    int  `json:"warn"`
	Fail    int  `json:"fail"`
	Info    int  `json:"info"`
	Healthy bool `json:"healthy"` // no failures
}

// Computer identifies the machine the tool ran on.
type Computer struct {
	Name         string `json:"name"`
	FQDN         string `json:"fqdn"`
	Domain       string `json:"domain"`
	PartOfDomain bool   `json:"part_of_domain"`
	OS           string `json:"os"`
	Version      string `json:"version"`
	ProductType  int    `json:"product_type"` // 1 workstation, 2 DC, 3 server
	PSVersion    string `json:"ps_version"`
}

// Certificate is one entry of facts.certificates (LocalMachine\My).
type Certificate struct {
	Thumbprint    string   `json:"thumbprint"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	DNSNames      []string `json:"dns_names"`
	NotAfter      string   `json:"not_after"`
	HasPrivateKey bool     `json:"has_private_key"`
	ServerAuth    bool     `json:"server_auth"`
	SelfSigned    bool     `json:"self_signed"`
	Template      string   `json:"template"`
}

// Listener is one entry of facts.listeners.
type Listener struct {
	Address    string `json:"address"`
	Transport  string `json:"transport"`
	Port       int    `json:"port"`
	Hostname   string `json:"hostname"`
	Enabled    bool   `json:"enabled"`
	Thumbprint string `json:"thumbprint"`
	Source     string `json:"source"` // GPO, Compatibility, registry, ""
}

// Report is the tool's output.
type Report struct {
	Tool        string    `json:"tool"`
	ToolVersion string    `json:"tool_version"`
	Mode        string    `json:"mode"`
	WhatIf      bool      `json:"what_if"`
	Error       string    `json:"error"`
	Computer    Computer  `json:"computer"`
	Names       []string  `json:"names"`
	Port        int       `json:"port"`
	Findings    []Finding `json:"findings"`
	Before      []Finding `json:"before,omitempty"` // Configure: findings before the changes
	Actions     []Action  `json:"actions"`
	Summary     Summary   `json:"summary"`

	// Picked out of the raw facts for the UI (certificate picker, listener
	// table). The full facts stay available as Facts.
	Certificates []Certificate   `json:"certificates"`
	Listeners    []Listener      `json:"listeners"`
	Facts        json.RawMessage `json:"facts,omitempty"`
}

// rawReport mirrors the script's JSON where it differs from Report
// (facts use the script's camelCase names).
type rawFacts struct {
	Certificates []struct {
		Thumbprint    string    `json:"thumbprint"`
		Subject       string    `json:"subject"`
		Issuer        string    `json:"issuer"`
		DNSNames      oneOrMany `json:"dnsNames"`
		NotAfter      string    `json:"notAfter"`
		HasPrivateKey bool      `json:"hasPrivateKey"`
		ServerAuth    bool      `json:"serverAuth"`
		SelfSigned    bool      `json:"selfSigned"`
		Template      string    `json:"template"`
	} `json:"certificates"`
	Listeners []Listener `json:"listeners"`
}

// oneOrMany accepts a JSON string or array of strings. Windows PowerShell
// 4/5 sometimes serializes a one-element array as its element.
type oneOrMany []string

func (o *oneOrMany) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '[' {
		var v []string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*o = v
		return nil
	}
	if string(b) == "null" {
		*o = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*o = []string{s}
	return nil
}

// ParseReport decodes the tool's JSON output.
func ParseReport(b []byte) (Report, error) {
	b = bytes.TrimPrefix(bytes.TrimSpace(b), []byte("\xef\xbb\xbf"))
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("winrm-https: bad report: %w", err)
	}
	if r.Tool != "patchwright-winrm-https" {
		return r, errors.New("winrm-https: output is not a winrm-https report")
	}
	if len(r.Facts) > 0 {
		var f rawFacts
		if err := json.Unmarshal(r.Facts, &f); err == nil {
			for _, c := range f.Certificates {
				r.Certificates = append(r.Certificates, Certificate{
					Thumbprint: c.Thumbprint, Subject: c.Subject, Issuer: c.Issuer, DNSNames: c.DNSNames,
					NotAfter: c.NotAfter, HasPrivateKey: c.HasPrivateKey, ServerAuth: c.ServerAuth,
					SelfSigned: c.SelfSigned, Template: c.Template,
				})
			}
			r.Listeners = f.Listeners
		}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Actions == nil {
		r.Actions = []Action{}
	}
	return r, nil
}

// Finding returns the finding with id, if present.
func (r Report) Finding(id string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// ---- running the tool on a server ----

const (
	workRoot = `C:\ProgramData\Patchwright\winrm-https`
	psBegin  = "===PW-BEGIN==="
	psEnd    = "===PW-END==="
)

// Runner runs the tool on a server through a transport.
type Runner struct {
	PollEvery time.Duration // default 2s
	Timeout   time.Duration // default 3m: the tool takes seconds
	// sleep is replaceable in tests.
	sleep func(ctx context.Context, d time.Duration) error
}

// Run uploads the tool, runs it as SYSTEM with opts and returns its report.
// The scheduled task and working directory are removed afterwards.
func (r Runner) Run(ctx context.Context, t transport.Transport, opts Options) (Report, error) {
	if opts.Mode == "" {
		opts.Mode = ModeCheck
	}
	opts.OutFile = "result.json"
	params, err := json.Marshal(opts)
	if err != nil {
		return Report{}, err
	}
	id, err := runID()
	if err != nil {
		return Report{}, err
	}
	dir := workRoot + `\run-` + id
	task := `\Patchwright\WinRM HTTPS ` + id
	script := dir + `\` + ScriptName

	if _, err := runPS(ctx, t, "task-prepare", map[string]string{"root": workRoot, "dir": dir}); err != nil {
		return Report{}, fmt.Errorf("prepare: %w", err)
	}
	defer cleanup(ctx, t, task, dir)
	if err := t.Put(ctx, script, bytes.NewReader(transport.PowerShellFileBytes(string(Script()))), 0o600); err != nil {
		return Report{}, fmt.Errorf("upload %s: %w", ScriptName, err)
	}
	if err := t.Put(ctx, dir+`\params.json`, bytes.NewReader(params), 0o600); err != nil {
		return Report{}, fmt.Errorf("upload params: %w", err)
	}
	if _, err := runPS(ctx, t, "task-start", map[string]string{"task": task, "script": script}); err != nil {
		return Report{}, fmt.Errorf("start: %w", err)
	}

	every, timeout := r.PollEvery, r.Timeout
	if every <= 0 {
		every = 2 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	sleep := r.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	deadline := time.Now().Add(timeout)
	for {
		out, err := runPS(ctx, t, "task-poll", map[string]string{"dir": dir})
		if err != nil {
			return Report{}, fmt.Errorf("poll: %w", err)
		}
		var v struct {
			Done   bool   `json:"done"`
			Result string `json:"result"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			return Report{}, fmt.Errorf("poll: %w", err)
		}
		if v.Done {
			rep, err := ParseReport([]byte(v.Result))
			if err != nil {
				return rep, err
			}
			if rep.Error != "" {
				return rep, fmt.Errorf("winrm-https on server: %s", rep.Error)
			}
			return rep, nil
		}
		if time.Now().After(deadline) {
			return Report{}, fmt.Errorf("winrm-https: no result after %s (the scheduled task did not finish; check Task Scheduler on the server)", timeout)
		}
		if err := sleep(ctx, every); err != nil {
			return Report{}, err
		}
	}
}

func cleanup(ctx context.Context, t transport.Transport, task, dir string) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, _ = runPS(cctx, t, "task-cleanup", map[string]string{"task": task, "dir": dir})
}

func runID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// psScript assembles common.ps1 + a helper script. Parameters travel as
// base64 JSON ($PW), so no value ever needs PowerShell quoting. Same
// scheme as internal/snapshot/ossnap.
func psScript(name string, params any) (string, error) {
	common, err := winFS.ReadFile("winscripts/common.ps1")
	if err != nil {
		return "", err
	}
	body, err := winFS.ReadFile("winscripts/" + name + ".ps1")
	if err != nil {
		return "", fmt.Errorf("winrm-https: unknown script %q", name)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# pw-winrm-https: %s\n", name)
	if params != nil {
		js, err := json.Marshal(params)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, "$PW = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')))\n",
			base64.StdEncoding.EncodeToString(js))
	}
	sb.WriteString(psCompact(string(common)))
	sb.WriteString(psCompact(string(body)))
	return sb.String(), nil
}

// psCompact drops comment lines, blank lines and indentation, so helper
// scripts fit cmd.exe's 8191-character command line as -EncodedCommand.
func psCompact(src string) string {
	var sb strings.Builder
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	return sb.String()
}

// runPS runs a helper script and returns the JSON between the markers.
func runPS(ctx context.Context, t transport.Transport, name string, params any) ([]byte, error) {
	script, err := psScript(name, params)
	if err != nil {
		return nil, err
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: script})
	if err != nil {
		return nil, err
	}
	out := string(res.Stdout)
	i := strings.Index(out, psBegin)
	j := strings.LastIndex(out, psEnd)
	if i < 0 || j < i {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(out)
		}
		return nil, fmt.Errorf("%s: exit %d: %s", name, res.ExitCode, msg)
	}
	return bytes.TrimSpace([]byte(out[i+len(psBegin) : j])), nil
}
