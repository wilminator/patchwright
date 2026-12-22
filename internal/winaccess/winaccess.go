// Package winaccess sets up and checks remote management of Windows
// servers: WinRM and OpenSSH Server, with OpenSSH trusting Patchwright's
// SSH certificate authority (docs/clients/windows-remote-access.md).
//
// The work is one PowerShell script, winscripts/windows-remote-access.ps1,
// which is also offered as a download so admins can run exactly the same
// thing by hand, from a GPO startup script, or on a machine Patchwright
// cannot reach. From Patchwright it runs as SYSTEM through a one-shot
// scheduled task, over any transport that already works for the server.
// When none does, the connector falls back to RPC (SMB 445 plus the Service
// Control Manager), which needs only an administrator password: that is
// how a host with neither WinRM nor SSH gets its first remote access.
package winaccess

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

//go:embed winscripts/*.ps1
var winFS embed.FS

// ScriptName is the file name the standalone tool is downloaded as.
const ScriptName = "windows-remote-access.ps1"

// Script returns the standalone tool.
func Script() []byte {
	b, err := winFS.ReadFile("winscripts/" + ScriptName)
	if err != nil {
		panic(err) // embedded at build time
	}
	return b
}

// Mode selects what the tool does.
type Mode string

const (
	ModeCheck     Mode = "Check"
	ModeConfigure Mode = "Configure"
)

// Options are the tool's parameters (params.json). The names match
// Read-PWParamsFile in the script.
type Options struct {
	Mode                  Mode     `json:"mode"`
	WinRM                 bool     `json:"winrm,omitempty"`
	OpenSSH               bool     `json:"openssh,omitempty"`
	OpenFirewall          bool     `json:"open_firewall,omitempty"`
	FirewallRemoteAddress []string `json:"firewall_remote_address,omitempty"`
	CAKeys                string   `json:"ca_keys,omitempty"`
	RemoveCA              bool     `json:"remove_ca,omitempty"`
	PowerShellShell       bool     `json:"powershell_shell,omitempty"`
	MsiURL                string   `json:"msi_url,omitempty"`
	MsiSHA256             string   `json:"msi_sha256,omitempty"`
	WhatIf                bool     `json:"what_if,omitempty"`
	OutFile               string   `json:"out_file"` // set by Run
}

// Finding is one check result.
type Finding struct {
	ID      string `json:"id"`
	Area    string `json:"area"`   // winrm, ssh
	Status  string `json:"status"` // ok, warn, fail, info
	Message string `json:"message"`
	Fix     string `json:"fix"`
	Fixable bool   `json:"fixable"`
}

// Action is one change Configure made, would make (what_if) or failed.
type Action struct {
	Action string `json:"action"`
	Status string `json:"status"` // done, whatif, unchanged, failed
	Detail string `json:"detail"`
}

// Computer identifies the machine.
type Computer struct {
	Name              string `json:"name"`
	Domain            string `json:"domain"`
	PartOfDomain      bool   `json:"part_of_domain"`
	OS                string `json:"os"`
	Version           string `json:"version"`
	ProductType       int    `json:"product_type"`
	PSVersion         string `json:"ps_version"`
	CapabilityInstall bool   `json:"capability_install"`
}

// WinRMFacts and SSHFacts are what the script saw.
type WinRMFacts struct {
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
	HTTP      bool `json:"http"`
	HTTPS     bool `json:"https"`
	Firewall  bool `json:"firewall"`
}

type SSHFacts struct {
	Installed     bool   `json:"installed"`
	Running       bool   `json:"running"`
	StartType     string `json:"start_type"`
	SshdPath      string `json:"sshd_path"`
	CAConfigured  bool   `json:"ca_configured"`
	CAKeys        int    `json:"ca_keys"`
	CAMatches     bool   `json:"ca_matches"`
	DefaultShell  string `json:"default_shell"`
	Port          int    `json:"port"`
	Firewall      bool   `json:"firewall"`
	CAFilePresent bool   `json:"ca_file_present"`
}

// Report is the tool's output.
type Report struct {
	Mode     string    `json:"mode"`
	WhatIf   bool      `json:"what_if"`
	Error    string    `json:"error"`
	Computer Computer  `json:"computer"`
	Findings []Finding `json:"findings"`
	Actions  []Action  `json:"actions"`
	Facts    struct {
		WinRM WinRMFacts `json:"winrm"`
		SSH   SSHFacts   `json:"ssh"`
	} `json:"facts"`
	Summary struct {
		OK      int  `json:"ok"`
		Warn    int  `json:"warn"`
		Fail    int  `json:"fail"`
		Info    int  `json:"info"`
		Healthy bool `json:"healthy"`
	} `json:"summary"`
}

// ParseReport reads the script's JSON.
func ParseReport(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &r); err != nil {
		return r, fmt.Errorf("windows-remote-access report: %w", err)
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Actions == nil {
		r.Actions = []Action{}
	}
	return r, nil
}

const (
	workRoot = `C:\ProgramData\Patchwright\remote-access`
	psBegin  = "===PW-BEGIN==="
	psEnd    = "===PW-END==="
)

// Runner runs the tool on a server through a transport.
type Runner struct {
	PollEvery time.Duration // default 2s
	// Timeout default 15m: installing the OpenSSH capability downloads it.
	Timeout time.Duration
	sleep   func(ctx context.Context, d time.Duration) error
}

// Run uploads the tool, runs it as SYSTEM with opts and returns its report.
func (r Runner) Run(ctx context.Context, t transport.Transport, opts Options) (Report, error) {
	if opts.Mode == "" {
		opts.Mode = ModeCheck
	}
	opts.OutFile = "result.json"
	params, err := json.Marshal(opts)
	if err != nil {
		return Report{}, err
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return Report{}, err
	}
	id := hex.EncodeToString(b)
	dir := workRoot + `\run-` + id
	task := `\Patchwright\Remote access ` + id
	script := dir + `\` + ScriptName

	if _, err := runPS(ctx, t, "task-prepare", map[string]string{"root": workRoot, "dir": dir}); err != nil {
		return Report{}, fmt.Errorf("prepare: %w", err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _ = runPS(cctx, t, "task-cleanup", map[string]string{"task": task, "dir": dir})
	}()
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
		timeout = 15 * time.Minute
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
				return rep, fmt.Errorf("remote access tool on server: %s", rep.Error)
			}
			return rep, nil
		}
		if time.Now().After(deadline) {
			return Report{}, fmt.Errorf("remote access: no result after %s (check Task Scheduler on the server)", timeout)
		}
		if err := sleep(ctx, every); err != nil {
			return Report{}, err
		}
	}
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

// psScript assembles common.ps1 + a helper script, parameters as base64
// JSON ($PW), so no value ever needs PowerShell quoting.
func psScript(name string, params any) (string, error) {
	common, err := winFS.ReadFile("winscripts/common.ps1")
	if err != nil {
		return "", err
	}
	body, err := winFS.ReadFile("winscripts/" + name + ".ps1")
	if err != nil {
		return "", fmt.Errorf("windows-remote-access: unknown script %q", name)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# pw-remote-access: %s\n", name)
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

// psCompact drops comment and blank lines and indentation so helper
// scripts fit cmd.exe's 8191-character command line.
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
		msg := transport.ErrorText(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(out)
		}
		return nil, fmt.Errorf("%s: exit %d: %s", name, res.ExitCode, msg)
	}
	return bytes.TrimSpace([]byte(out[i+len(psBegin) : j])), nil
}
