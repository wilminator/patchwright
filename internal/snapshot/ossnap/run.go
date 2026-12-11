package ossnap

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// runSh runs a POSIX script as root and returns stdout. A non-zero exit is
// an error carrying stderr, which is where the tools explain themselves.
func runSh(ctx context.Context, t transport.Transport, script string) (string, error) {
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Script: script, Sudo: true})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(res.Stdout))
		}
		return string(res.Stdout), fmt.Errorf("exit %d: %s", res.ExitCode, msg)
	}
	return string(res.Stdout), nil
}

// shq quotes s for a POSIX shell: wrap in single quotes, and spell each
// embedded single quote as '\”. Names are already sanitized by
// snapshot.SnapshotName, but quoting anyway means no value can ever be
// interpreted by the shell.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// The PowerShell scripts live in winscripts/ as .ps1 files, embedded, the
// same way internal/osdriver ships its scripts. They must run on Windows
// PowerShell 4.0 (a test checks with osdriver.PowerShell4Problems).
//
//go:embed winscripts/*.ps1
var winFS embed.FS

const (
	psBegin = "===PW-BEGIN==="
	psEnd   = "===PW-END==="
)

// psScript assembles common.ps1 + the named script. Parameters travel as
// base64 JSON ($PW), so no value ever needs PowerShell quoting.
func psScript(name string, params any) (string, error) {
	common, err := winFS.ReadFile("winscripts/common.ps1")
	if err != nil {
		return "", err
	}
	body, err := winFS.ReadFile("winscripts/" + name + ".ps1")
	if err != nil {
		return "", fmt.Errorf("ossnap: unknown script %q", name)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# pw-ossnap: %s\n", name)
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

// psCompact drops comment lines, blank lines and indentation. Scripts
// travel as -EncodedCommand (UTF-16, then base64: about 2.7x the size) and
// over SSH through cmd.exe, which caps a command line at 8191 characters.
// Safe because the scripts use no here-strings (a test checks); the
// comments stay in the .ps1 files for humans.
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

// runPS runs an embedded script and returns the JSON between the markers.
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
		return nil, fmt.Errorf("windows %s: exit %d: %s", name, res.ExitCode, msg)
	}
	return bytes.TrimSpace([]byte(out[i+len(psBegin) : j])), nil
}

// ---- reboot handling ----

// bootID returns a value that changes on every boot. Linux has exactly
// that in /proc/sys/kernel/random/boot_id; on Windows LastBootUpTime is
// stable for one boot. Comparing ids avoids the clock-skew tolerance a
// boot-time comparison needs.
func bootID(ctx context.Context, t transport.Transport, family string) (string, error) {
	if family == "windows" {
		out, err := runPS(ctx, t, "bootid", nil)
		if err != nil {
			return "", err
		}
		var v struct {
			Boot string `json:"boot"`
		}
		if err := json.Unmarshal(out, &v); err != nil || v.Boot == "" {
			return "", fmt.Errorf("windows boot id: %q", out)
		}
		return v.Boot, nil
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Script: "cat /proc/sys/kernel/random/boot_id"})
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(res.Stdout))
	if res.ExitCode != 0 || id == "" {
		return "", fmt.Errorf("read boot_id: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return id, nil
}

// linuxRebootScript detaches the reboot so the command returns before the
// connection drops (same approach as internal/osdriver).
const linuxRebootScript = `nohup sh -c 'sleep 2; systemctl reboot || /sbin/shutdown -r now' >/dev/null 2>&1 &`

func issueReboot(ctx context.Context, t transport.Transport, family string) error {
	if family == "windows" {
		_, err := runPS(ctx, t, "restart", nil)
		return err
	}
	_, err := runSh(ctx, t, linuxRebootScript)
	return err
}

// waitReboot waits until the server answers with a boot id different from
// before. Like the reboot job (internal/jobs), it waits a while before the
// first attempt (the host is still shutting down), then retries with
// exponential backoff until RebootTimeoutMinutes.
//
// stillUp, if set, runs whenever the host answers from the old boot. It
// lets a revert notice that its restart will never come (e.g. the restore
// worker wrote an error) instead of waiting out the whole timeout.
func (p *Provider) waitReboot(ctx context.Context, serverID int64, family, before string, stillUp func(context.Context, transport.Transport) error) error {
	timeout := time.Duration(p.Settings.withDefaults().RebootTimeoutMinutes) * time.Minute
	first, lo, hi := p.RebootFirstWait, p.PollMin, p.PollMax
	if first <= 0 {
		first = 30 * time.Second
	}
	if lo <= 0 {
		lo = 10 * time.Second
	}
	if hi <= 0 {
		hi = time.Minute
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	deadline := now().Add(timeout)
	wait, backoff := first, lo
	var last error
	for {
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
		done, err := p.checkBoot(ctx, serverID, family, before, stillUp)
		if done || (err != nil && !errors.Is(err, errNotBack)) {
			return err
		}
		last = err
		if !now().Before(deadline) {
			return fmt.Errorf("server did not come back after the revert reboot within %s (last: %v)", timeout, last)
		}
		wait, backoff = backoff, min(backoff*2, hi)
	}
}

// errNotBack wraps "keep waiting" conditions in checkBoot.
var errNotBack = errors.New("not back yet")

// checkBoot makes one reconnect attempt. It returns done=true once the
// boot id changed, errNotBack-wrapped errors to keep waiting, and any
// other error (from stillUp) to give up.
func (p *Provider) checkBoot(ctx context.Context, serverID int64, family, before string, stillUp func(context.Context, transport.Transport) error) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, _, err := p.connect(cctx, serverID)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errNotBack, err)
	}
	defer t.Close()
	id, err := bootID(cctx, t, family)
	switch {
	case err != nil:
		return false, fmt.Errorf("%w: %v", errNotBack, err)
	case id != before:
		return true, nil
	case stillUp != nil:
		if err := stillUp(cctx, t); err != nil {
			return false, err
		}
	}
	return false, fmt.Errorf("%w: still running the previous boot", errNotBack)
}
