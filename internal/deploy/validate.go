package deploy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// ValidationRunner is what the orchestrator calls after install/reboot.
// *Validator implements it; tests fake it.
type ValidationRunner interface {
	// HealthCheck polls until the server answers or timeout passes. It is
	// the gate between "reboot job finished" and "run validation".
	HealthCheck(ctx context.Context, serverID int64, timeout time.Duration) error
	// Validate runs every built-in check and script of the plan. It
	// returns combined output and a non-nil error if any check failed.
	Validate(ctx context.Context, serverID int64, plan DeploymentPlan) (output string, err error)
	// RunHook runs one script (an HA cluster's drain or resume step) on
	// the server; a non-zero exit is an error.
	RunHook(ctx context.Context, serverID int64, ref ValidationRef) (output string, err error)
}

// ErrValidationFailed wraps every failed check so callers can tell a
// failing health check from an infrastructure error with errors.Is.
var ErrValidationFailed = errors.New("validation failed")

// maxOutput caps captured validation output per server so a chatty
// script cannot bloat the deployments table.
const maxOutput = 64 << 10

// Validator runs validation scripts and built-in checks.
//
// Scripts and the "host reachable" / "service running" checks run *on the
// server* through the Connector. The TCP and HTTP checks run *from the
// Patchwright server* (Dial / HTTP), because the question they answer is
// "can clients reach the service", not "is it listening on localhost".
type Validator struct {
	Connector Connector
	Scripts   interface {
		GetScript(ctx context.Context, id int64, version int) (ValidationScript, error)
	}
	// Overrides, when set, supplies a server's own values for a script's
	// settings (they win over the plan's and the group's).
	Overrides ParamStore
	// Dial defaults to a net.Dialer; tests replace it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// HTTP defaults to a client with a 30s timeout.
	HTTP *http.Client
	// PollInterval is the health check retry interval (default 10s).
	PollInterval time.Duration
}

// HealthCheck implements ValidationRunner.
func (v *Validator) HealthCheck(ctx context.Context, serverID int64, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	interval := v.PollInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	var last error
	for {
		_, err := v.hostReachable(ctx, serverID)
		if err == nil {
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: server not reachable within %s: %v", ErrValidationFailed, timeout, last)
		case <-time.After(interval):
		}
	}
}

// Validate implements ValidationRunner. All checks run even after one
// fails, so the operator sees the full picture in one place.
func (v *Validator) Validate(ctx context.Context, serverID int64, plan DeploymentPlan) (string, error) {
	var out strings.Builder
	var failed []string
	record := func(name, output string, err error) {
		status := "PASS"
		if err != nil {
			status = "FAIL"
			failed = append(failed, name)
		}
		fmt.Fprintf(&out, "== %s: %s\n", name, status)
		if output != "" {
			out.WriteString(strings.TrimRight(output, "\n"))
			out.WriteString("\n")
		}
		if err != nil {
			fmt.Fprintf(&out, "error: %v\n", err)
		}
	}
	for _, c := range plan.Checks {
		o, err := v.runCheck(ctx, serverID, c)
		name := string(c.Kind)
		if c.Arg != "" {
			name += " " + c.Arg
		}
		record(name, o, err)
	}
	for _, ref := range plan.Validations {
		s, err := v.Scripts.GetScript(ctx, ref.ScriptID, ref.Version)
		if err != nil {
			record(fmt.Sprintf("script %d v%d", ref.ScriptID, ref.Version), "", err)
			continue
		}
		o, err := v.runScript(ctx, serverID, s, ref.Params)
		record(fmt.Sprintf("script %q v%d", s.Name, s.Version), o, err)
	}
	text := out.String()
	if len(text) > maxOutput {
		text = text[:maxOutput] + "\n[truncated]\n"
	}
	if len(failed) > 0 {
		return text, fmt.Errorf("%w: %s", ErrValidationFailed, strings.Join(failed, ", "))
	}
	return text, nil
}

func (v *Validator) runCheck(ctx context.Context, serverID int64, c BuiltinCheck) (string, error) {
	switch c.Kind {
	case CheckHostReachable:
		return v.hostReachable(ctx, serverID)
	case CheckServiceRunning:
		return v.serviceRunning(ctx, serverID, c.Arg)
	case CheckTCPPort:
		return v.tcpPort(ctx, serverID, c.Arg)
	case CheckHTTP200:
		return v.http200(ctx, serverID, c.Arg)
	}
	return "", fmt.Errorf("unknown check %q", c.Kind)
}

// run connects and runs one command, treating a non-zero exit as failure.
// build picks the shell and script once the server's OS family is known,
// so a check like "service running" needs only one connection.
func (v *Validator) run(ctx context.Context, serverID int64, timeout time.Duration, build func(osFamily string) (transport.Shell, string, error)) (string, error) {
	t, srv, err := v.Connector.Connect(ctx, serverID)
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	defer t.Close()
	shell, script, err := build(srv.OSFamily)
	if err != nil {
		return "", err
	}
	res, err := t.Run(ctx, transport.Command{Shell: shell, Script: script, Timeout: timeout})
	out := string(res.Stdout) + transport.ErrorText(res.Stderr)
	if err != nil {
		return out, err
	}
	if res.ExitCode != 0 {
		return out, fmt.Errorf("exit code %d", res.ExitCode)
	}
	return out, nil
}

func shellFor(osFamily string) transport.Shell {
	if osFamily == "windows" {
		return transport.PowerShell
	}
	return transport.POSIX
}

func (v *Validator) hostReachable(ctx context.Context, serverID int64) (string, error) {
	// "echo" exists in both sh and PowerShell (as an alias of Write-Output).
	return v.run(ctx, serverID, 30*time.Second, func(osFamily string) (transport.Shell, string, error) {
		return shellFor(osFamily), "echo patchwright-ok", nil
	})
}

// serviceRunning asks the service manager directly. The name is checked
// against a strict character set because it is pasted into a script.
func (v *Validator) serviceRunning(ctx context.Context, serverID int64, name string) (string, error) {
	if !validServiceName(name) {
		return "", fmt.Errorf("invalid service name %q", name)
	}
	return v.run(ctx, serverID, 30*time.Second, func(osFamily string) (transport.Shell, string, error) {
		if osFamily == "windows" {
			return transport.PowerShell, fmt.Sprintf(
				"$s = Get-Service -Name '%s' -ErrorAction Stop; $s.Status; if ($s.Status -ne 'Running') { exit 1 }", name), nil
		}
		return transport.POSIX, "systemctl is-active " + name, nil
	})
}

func validServiceName(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.@:", r)
		if !ok {
			return false
		}
	}
	return true
}

func (v *Validator) address(ctx context.Context, serverID int64) (string, error) {
	t, srv, err := v.Connector.Connect(ctx, serverID)
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	_ = t.Close()
	return srv.Address, nil
}

func (v *Validator) tcpPort(ctx context.Context, serverID int64, port string) (string, error) {
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	host, err := v.address(ctx, serverID)
	if err != nil {
		return "", err
	}
	dial := v.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	addr := net.JoinHostPort(host, port)
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	_ = c.Close()
	return "connected to " + addr, nil
}

func (v *Validator) http200(ctx context.Context, serverID int64, url string) (string, error) {
	if strings.Contains(url, "{host}") {
		host, err := v.address(ctx, serverID)
		if err != nil {
			return "", err
		}
		url = strings.ReplaceAll(url, "{host}", host)
	}
	client := v.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	msg := fmt.Sprintf("GET %s -> %d", url, resp.StatusCode)
	if resp.StatusCode != http.StatusOK {
		return msg, errors.New("expected status 200")
	}
	return msg, nil
}

// RunHook implements ValidationRunner.
func (v *Validator) RunHook(ctx context.Context, serverID int64, ref ValidationRef) (string, error) {
	s, err := v.Scripts.GetScript(ctx, ref.ScriptID, ref.Version)
	if err != nil {
		return "", err
	}
	out, err := v.runScript(ctx, serverID, s, ref.Params)
	if len(out) > maxOutput {
		out = out[:maxOutput] + "\n[truncated]\n"
	}
	return out, err
}

// ScriptSettings works out the values a run of s on this server uses: the
// values given with the use (plan or group), then the server's own. It
// returns them checked, and the script text with them written in.
func (v *Validator) ScriptSettings(ctx context.Context, serverID int64, s ValidationScript, given map[string]string) (values map[string]string, script string, err error) {
	defs := ParseParams(s.Script)
	if len(defs) == 0 {
		return nil, s.Script, nil
	}
	var own map[string]string
	if v.Overrides != nil {
		if own, err = v.Overrides.GetScriptParams(ctx, "server", serverID, s.ID); err != nil {
			return nil, "", err
		}
	}
	values, err = CheckParams(defs, MergeParams(given, own))
	if err != nil {
		return nil, "", fmt.Errorf("settings of script %q: %w", s.Name, err)
	}
	return values, ApplyParams(s.Script, s.Shell, defs, values), nil
}

// SettingsReport is one line per value in effect, for job output.
func SettingsReport(values map[string]string) string {
	if len(values) == 0 {
		return ""
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("settings in effect:\n")
	for _, n := range names {
		fmt.Fprintf(&b, "  %s = %q\n", n, values[n])
	}
	return b.String()
}

func (v *Validator) runScript(ctx context.Context, serverID int64, s ValidationScript, given map[string]string) (string, error) {
	values, script, err := v.ScriptSettings(ctx, serverID, s, given)
	if err != nil {
		return "", err
	}
	timeout := time.Duration(s.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	shell := transport.POSIX
	if s.Shell == ShellPowerShell {
		shell = transport.PowerShell
	} else {
		// sh cannot read Windows line endings ("do\r" is not "do"), and a
		// script written or uploaded on Windows may have them.
		script = strings.ReplaceAll(script, "\r\n", "\n")
	}
	out, err := v.run(ctx, serverID, timeout, func(string) (transport.Shell, string, error) {
		return shell, script, nil
	})
	return SettingsReport(values) + out, err
}
