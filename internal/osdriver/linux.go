package osdriver

// This file holds the pieces every Linux driver (apt, dnf, yum, zypper)
// shares: OS detection, running a command and checking its exit code, shell
// quoting, choosing which updates an install should touch, working out what
// actually got installed afterwards, and the delayed reboot.

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// DetectLinux reads /etc/os-release from the target and parses it.
//
// /usr/lib/os-release is the fallback because os-release(5) says that is
// the vendor copy and /etc/os-release may be missing on minimal images.
// The caller feeds the result to DriverFor to pick apt, dnf, yum or zypper.
func DetectLinux(ctx context.Context, t transport.Transport) (OSInfo, error) {
	res, err := linuxRun(ctx, t, "cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release", false, 0)
	if err != nil {
		return OSInfo{}, fmt.Errorf("detect linux: %w", err)
	}
	return ParseOSRelease(string(res.Stdout))
}

// linuxRun runs a POSIX script and returns an error unless the exit code is
// one of okCodes.
//
// Package managers use exit codes to report information, not just failure:
// `dnf check-update` exits 100 when updates exist, `zypper` uses 100-106 for
// "patches needed", "reboot needed" and so on. So every caller states which
// codes it considers success instead of us assuming "0 only".
//
// LC_ALL=C is exported first so that tools print untranslated, predictable
// output; our parsers match English keywords like "Inst" or "Conflicts".
func linuxRun(ctx context.Context, t transport.Transport, script string, sudo bool, okCodes ...int) (transport.Result, error) {
	return linuxRunTo(ctx, t, script, sudo, nil, okCodes...)
}

// linuxRunTo is linuxRun with the command's stdout also copied to out (a
// progress parser), when out is not nil.
func linuxRunTo(ctx context.Context, t transport.Transport, script string, sudo bool, out io.Writer, okCodes ...int) (transport.Result, error) {
	res, err := t.Run(ctx, transport.Command{
		Shell:  transport.POSIX,
		Script: "export LC_ALL=C\n" + script,
		Sudo:   sudo,
		Stdout: out,
	})
	if err != nil {
		return res, err
	}
	if !slices.Contains(okCodes, res.ExitCode) {
		killed := ""
		if res.ExitCode == 137 { // 128 + SIGKILL
			killed = " (killed, usually because the server ran out of memory)"
		}
		return res, fmt.Errorf("%q exited %d%s: %s", linuxFirstLine(script), res.ExitCode, killed, linuxTail(res))
	}
	return res, nil
}

// linuxTail returns the last few hundred bytes of stderr (or stdout when
// stderr is empty) for error messages, which is where package managers put
// the actual reason for a failure.
func linuxTail(res transport.Result) string {
	s := strings.TrimSpace(string(res.Stderr))
	if s == "" {
		s = strings.TrimSpace(string(res.Stdout))
	}
	const max = 500
	if len(s) > max {
		s = "..." + s[len(s)-max:]
	}
	return s
}

// linuxFirstLine names a script in error messages: its first line that is
// not an "export" preamble, which is usually the command that failed.
func linuxFirstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "export ") {
			return l
		}
	}
	return s
}

// linuxQuote wraps s in single quotes for /bin/sh. Inside single quotes
// nothing is special except the single quote itself, which we close,
// escape with a backslash, and reopen.
func linuxQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// linuxPkgName is what we accept as a package name from an API caller.
// Real names (deb, rpm) fit easily; the first character may not be "-" so a
// name can never be mistaken for a command-line option ("--allow-unauthenticated").
var linuxPkgName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+:~@-]*$`)

// linuxValidateNames rejects anything that does not look like a package name.
// Names are also shell-quoted later; validating first gives a clear error and
// is defence in depth.
func linuxValidateNames(names []string) error {
	for _, n := range names {
		if !linuxPkgName.MatchString(n) {
			return fmt.Errorf("invalid package name %q", n)
		}
	}
	return nil
}

// linuxSelect picks the updates an install should apply.
//
//   - Packages set: only updates whose name (or name.arch) is listed.
//   - SecurityOnly: only updates flagged Security.
//   - Both: the intersection. Neither: everything.
//
// Named packages with no pending update are silently ignored: there is
// nothing to install for them.
func linuxSelect(updates []model.Update, p model.InstallParams) []model.Update {
	var out []model.Update
	for _, u := range updates {
		if p.SecurityOnly && !u.Security {
			continue
		}
		if len(p.Packages) > 0 &&
			!slices.Contains(p.Packages, u.Name) &&
			!slices.Contains(p.Packages, u.Name+"."+u.Arch) &&
			!slices.Contains(p.Packages, u.Name+":"+u.Arch) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// Select returns the updates an install with params p would apply on a
// Linux server.
func Select(updates []model.Update, p model.InstallParams) []model.Update {
	return linuxSelect(updates, p)
}

// linuxSettle compares what we meant to install with a fresh update scan
// taken after the install. Package managers' own output is hard to parse
// reliably across versions, so re-scanning is the trustworthy way to learn
// what happened.
//
// An update counts as failed only if it is still pending AND the installed
// version did not move. If the installed version changed but a newer update
// is still offered (e.g. `dnf upgrade --security` installed the minimal
// fixed version), the update we were asked for did go in.
func linuxSettle(selected, after []model.Update) (installed, failed []model.Update) {
	pending := map[string]model.Update{}
	for _, u := range after {
		pending[u.Name+"\x00"+u.Arch] = u
	}
	for _, u := range selected {
		if a, ok := pending[u.Name+"\x00"+u.Arch]; ok && a.CurrentVersion == u.CurrentVersion {
			failed = append(failed, u)
		} else {
			installed = append(installed, u)
		}
	}
	return installed, failed
}

// linuxInstall is the install skeleton shared by all Linux drivers:
// scan, select, run the package manager, re-scan, settle, check reboot.
// run receives the selected updates and performs the actual install.
//
// If the package manager fails we still re-scan and return the result
// alongside the error, so the job can record which packages did go in.
func linuxInstall(ctx context.Context, t transport.Transport, d Driver, p model.InstallParams,
	run func(ctx context.Context, t transport.Transport, sel []model.Update) error) (InstallResult, error) {
	start := time.Now()
	if err := linuxValidateNames(p.Packages); err != nil {
		return InstallResult{}, err
	}
	ReportProgress(ctx, Progress{Phase: model.PhaseScanning, Percent: -1})
	before, err := d.AvailableUpdates(ctx, t)
	if err != nil {
		return InstallResult{}, err
	}
	sel := linuxSelect(before, p)
	var res InstallResult
	var runErr error
	if len(sel) > 0 {
		// Until the package manager's output says otherwise, the total is
		// the number of updates we selected.
		ReportProgress(ctx, Progress{Phase: model.PhaseInstalling, Total: len(sel), Percent: -1})
		runErr = run(ctx, t, sel)
		ReportProgress(ctx, Progress{Phase: model.PhaseVerifying, Percent: -1})
		after, err := d.AvailableUpdates(ctx, t)
		if err != nil {
			// We cannot tell what went in; report everything as failed
			// rather than claiming success.
			res.Failed = sel
			res.Duration = time.Since(start)
			return res, linuxJoinErr(runErr, err)
		}
		res.Installed, res.Failed = linuxSettle(sel, after)
	}
	reboot, _, err := d.RebootRequired(ctx, t)
	res.RebootRequired = reboot
	res.Duration = time.Since(start)
	return res, linuxJoinErr(runErr, err)
}

func linuxJoinErr(a, b error) error {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return fmt.Errorf("%w; %w", a, b)
}

// linuxRebootScript schedules a reboot two seconds in the future and returns
// immediately. If we ran `systemctl reboot` directly, the SSH session would
// be killed mid-command and the transport would report an error even though
// the reboot worked. nohup + background + redirected output fully detach the
// child so the shell can exit cleanly first. shutdown -r is the fallback for
// systems without systemd (e.g. old containers).
const linuxRebootScript = `nohup sh -c 'sleep 2; systemctl reboot || /sbin/shutdown -r now' >/dev/null 2>&1 &`

// linuxReboot runs linuxRebootScript as root.
func linuxReboot(ctx context.Context, t transport.Transport) error {
	_, err := linuxRun(ctx, t, linuxRebootScript, true, 0)
	return err
}

// linuxRebootLikely guesses whether updating a package will need a reboot.
// Kernels obviously do; glibc, systemd and dbus are loaded by PID 1 or
// nearly every process, so in practice they do too. This is a hint for the
// UI, not a promise: RebootRequired asks the OS after the fact.
func linuxRebootLikely(name string) bool {
	for _, p := range []string{"kernel", "linux-image", "linux-modules", "linux-generic", "linux-signed"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	switch name {
	case "glibc", "libc6", "systemd", "dbus", "dbus-broker", "microcode_ctl", "intel-microcode", "amd64-microcode", "linux-firmware":
		return true
	}
	return false
}

// linuxSeverity maps the many spellings of advisory severity onto the
// model's four levels. Amazon Linux says "medium" where Red Hat says
// "Moderate"; SUSE uses lowercase.
func linuxSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "important", "high":
		return "Important"
	case "moderate", "medium":
		return "Moderate"
	case "low":
		return "Low"
	}
	return ""
}

// linuxSeverityRank orders severities so we can keep the worst one when a
// package is covered by several advisories.
func linuxSeverityRank(s string) int {
	return map[string]int{"Low": 1, "Moderate": 2, "Important": 3, "Critical": 4}[s]
}
