package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// ScanSummary is the result stored on a scan job (and embedded in install
// and reboot results after their re-scan).
type ScanSummary struct {
	OS              string   `json:"os"`
	Driver          string   `json:"driver"`
	Packages        int      `json:"packages"`
	Updates         int      `json:"updates"`
	SecurityUpdates int      `json:"security_updates"`
	RebootRequired  bool     `json:"reboot_required"`
	RebootReasons   []string `json:"reboot_reasons,omitempty"`
}

// InstallJobResult is the result stored on an install job.
type InstallJobResult struct {
	Install osdriver.InstallResult `json:"install"`
	After   *ScanSummary           `json:"after,omitempty"`
	// Rounds and Remaining describe an until_caught_up install.
	Rounds    int `json:"rounds,omitempty"`
	Remaining int `json:"remaining,omitempty"`
	// Error is set when the installer itself broke off, as opposed to
	// running to its end with some updates failing. A deployment stops for
	// that server then, even if some updates went in.
	Error string `json:"error,omitempty"`
}

// incompleteError makes the runner record the job as "incomplete".
type incompleteError struct{ msg string }

func (e *incompleteError) Error() string { return e.msg }

// installOutcome turns an install result into the job's error: nil when
// everything went in, incompleteError when only a part did. err is the
// installer's own error, if it broke off.
func installOutcome(r osdriver.InstallResult, err error) error {
	var failed []string
	for _, u := range r.Failed {
		// A requested update this server does not need is not a failure.
		if u.Title == osdriver.NotOffered {
			continue
		}
		name := u.Title
		if name == "" {
			name = u.Name
		}
		failed = append(failed, name)
	}
	if err == nil && len(failed) == 0 {
		return nil
	}
	if err != nil && len(r.Installed) == 0 {
		return fmt.Errorf("install: %w", err)
	}
	msg := fmt.Sprintf("%d updates installed, %d did not install", len(r.Installed), len(failed))
	if len(failed) > 0 {
		msg += ": " + strings.Join(failed[:min(3, len(failed))], "; ")
		if len(failed) > 3 {
			msg += "; ..."
		}
	}
	if err != nil {
		msg += "; the installer stopped: " + err.Error()
	}
	if len(r.Installed) == 0 {
		return errors.New(msg)
	}
	return &incompleteError{msg}
}

// RebootJobResult is the result stored on a reboot job.
type RebootJobResult struct {
	BootBefore time.Time    `json:"boot_before"`
	BootAfter  time.Time    `json:"boot_after"`
	Downtime   string       `json:"downtime"`
	After      *ScanSummary `json:"after,omitempty"`
	// Signal says what told the job the server was back first: "callback"
	// (the opt-in run-once script), "agent" (its tunnel reconnected) or
	// empty for plain polling. RebootNeeded is what that signal reported.
	Signal       string `json:"signal,omitempty"`
	RebootNeeded *bool  `json:"reboot_needed,omitempty"`
}

// pickDriver detects the OS and returns its package-manager driver. We
// detect on every job instead of trusting Server.Driver because an
// in-place OS upgrade can change the right driver (e.g. yum -> dnf).
func pickDriver(ctx context.Context, env *Env, t transport.Transport) (osdriver.OSInfo, osdriver.Driver, error) {
	if env.runner.cfg.Detect == nil {
		return osdriver.OSInfo{}, nil, fmt.Errorf("jobs: no Detect configured")
	}
	info, err := env.runner.cfg.Detect(ctx, t)
	if err != nil {
		return info, nil, fmt.Errorf("detect OS: %w", err)
	}
	name := "windows"
	if info.Family != "windows" {
		if name, err = osdriver.DriverFor(info); err != nil {
			return info, nil, err
		}
	}
	d, ok := osdriver.Get(name)
	if !ok {
		return info, nil, fmt.Errorf("driver %q is not available in this build", name)
	}
	return info, d, nil
}

// checkSubscription fails a RHEL job when the host's Red Hat subscription is
// not working, so an unregistered or expired machine is flagged instead of
// looking fully patched. Other distributions skip it.
func checkSubscription(ctx context.Context, env *Env, info osdriver.OSInfo, t transport.Transport) error {
	if !osdriver.NeedsSubscriptionCheck(info) {
		return nil
	}
	note, err := osdriver.CheckRHELSubscription(ctx, t)
	if err != nil {
		return err
	}
	env.Logf("RHEL subscription OK: %s", note)
	return nil
}

// windowsUpdateContext applies the server's Windows update source
// (model.ResolveUpdateSource) to ctx, and logs which one and why. Any
// failure to look it up falls back to the device configuration: it is the
// behaviour the server had before the setting existed, so it is safe.
func windowsUpdateContext(ctx context.Context, env *Env, serverID int64) context.Context {
	policy := env.runner.cfg.WindowsUpdate
	if policy == nil {
		return ctx
	}
	src, why := model.UpdateSourceDevice, "default"
	srv, err := env.Store.GetServer(ctx, serverID)
	if err == nil {
		src, why, err = policy.EffectiveSource(ctx, srv)
	}
	if err != nil {
		env.Logf("warning: could not read the Windows update source setting, using the device configuration: %v", err)
		src = model.UpdateSourceDevice
	} else {
		env.Logf("Windows update source: %s (%s)", src, why)
	}
	return osdriver.WithWindowsUpdateSource(ctx, src)
}

// fullScan gathers inventory, updates and reboot state and saves them.
func fullScan(ctx context.Context, env *Env, serverID int64, t transport.Transport) (*ScanSummary, error) {
	info, d, err := pickDriver(ctx, env, t)
	if err != nil {
		return nil, err
	}
	env.Logf("detected %s (%s %s), driver %s", info.Name, info.ID, info.Version, d.Name())
	support := osdriver.SupportFor(info, time.Now())
	if !support.Supported {
		env.Logf("warning: %s", support.Notice)
	}
	if err := checkSubscription(ctx, env, info, t); err != nil {
		return nil, err
	}
	var pkgs []model.Package
	if info.Family == "windows" {
		// Windows inventory also reports the device's update configuration
		// (WSUS policy, registered services), which we record.
		ctx = osdriver.WithWindowsProgress(windowsUpdateContext(ctx, env, serverID), env.Output)
		inv, ierr := osdriver.InventoryWindows(ctx, t)
		if ierr != nil {
			return nil, fmt.Errorf("inventory: %w", ierr)
		}
		pkgs = inv.Packages
		env.Logf("device update configuration: %s", inv.UpdateSource)
		if p := env.runner.cfg.WindowsUpdate; p != nil {
			if rerr := p.RecordDetected(context.WithoutCancel(ctx), serverID, inv.UpdateSource); rerr != nil {
				env.runner.cfg.Logger.Warn("jobs: record windows update source", "server", serverID, "err", rerr)
			}
		}
	} else if pkgs, err = d.Inventory(ctx, t); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	ups, err := d.AvailableUpdates(ctx, t)
	if err != nil {
		return nil, fmt.Errorf("available updates: %w", err)
	}
	reboot, reasons, err := d.RebootRequired(ctx, t)
	if err != nil {
		return nil, fmt.Errorf("reboot check: %w", err)
	}
	rel := osdriver.CheckRelease(ctx, t, info)
	if rel.Notice != "" {
		env.Logf("release: %s", rel.Notice)
	}
	r := store.ScanResult{
		ReleaseNotice: rel.Notice, ReleaseTarget: rel.Target, SupportNotice: support.Notice,
		OSFamily: info.Family, OSID: info.ID, OSVersion: info.Version, OSName: info.Name,
		Timezone: osdriver.DetectTimezone(ctx, t, info.Family),
		Driver:   d.Name(), Packages: pkgs, Updates: ups,
		RebootRequired: reboot, RebootReasons: reasons,
	}
	if err := env.Store.SaveScanResult(context.WithoutCancel(ctx), serverID, r); err != nil {
		return nil, fmt.Errorf("save scan: %w", err)
	}
	sum := &ScanSummary{
		OS: info.Name, Driver: d.Name(), Packages: len(pkgs), Updates: len(ups),
		RebootRequired: reboot, RebootReasons: reasons,
	}
	for _, u := range ups {
		if u.Security {
			sum.SecurityUpdates++
		}
	}
	env.Logf("%d packages, %d updates (%d security), reboot required: %v",
		sum.Packages, sum.Updates, sum.SecurityUpdates, sum.RebootRequired)
	return sum, nil
}

// scanHandler: connect, detect, inventory, updates, reboot state. Any
// failure is also saved on the server (SaveScanError) so the server list
// shows "last scan failed" without opening the job.
func scanHandler(ctx context.Context, job model.Job, env *Env) (any, error) {
	env.SetPhase(model.PhaseScanning)
	srv, err := env.Store.GetServer(ctx, job.ServerID)
	if err != nil {
		return nil, err
	}
	sum, err := func() (*ScanSummary, error) {
		t, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		return fullScan(ctx, env, srv.ID, t)
	}()
	if err != nil {
		if serr := env.Store.SaveScanError(context.WithoutCancel(ctx), srv.ID, err.Error()); serr != nil {
			env.runner.cfg.Logger.Warn("jobs: save scan error", "server", srv.ID, "err", serr)
		}
		return nil, err
	}
	return sum, nil
}

// installHandler installs updates per model.InstallParams, then re-scans
// so the server's update count and reboot flag are current. A full
// re-scan (not just updates) because installed package versions changed.
func installHandler(ctx context.Context, job model.Job, env *Env) (any, error) {
	var p model.InstallParams
	if len(job.Params) > 0 {
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, fmt.Errorf("bad install params: %w", err)
		}
	}
	srv, err := env.Store.GetServer(ctx, job.ServerID)
	if err != nil {
		return nil, err
	}
	env.SetPhase(model.PhasePreparing)
	raw, err := env.Connect(ctx, srv)
	if err != nil {
		return nil, err
	}
	// raw is replaced when a round reboots the server.
	defer func() {
		if raw != nil {
			raw.Close()
		}
	}()
	t := env.Stream(raw)

	info, d, err := pickDriver(ctx, env, raw)
	if err != nil {
		return nil, err
	}
	if info.Family == "windows" {
		// The worker's log lines (what is downloading, what failed and why).
		ctx = osdriver.WithWindowsProgress(windowsUpdateContext(ctx, env, srv.ID), env.Output)
	}
	if err := checkSubscription(ctx, env, info, raw); err != nil {
		return nil, err
	}
	release := ""
	if p.Release != "" {
		release = p.Release
		env.Logf("moving to release %s and installing all of its updates", release)
		p.Packages, p.SecurityOnly = nil, false
	} else if p.NewRelease {
		release = osdriver.CheckRelease(ctx, raw, info).Target
		if release == "" {
			env.Logf("no newer release to move to; installing the current one's updates")
		} else {
			env.Logf("moving to release %s and installing all of its updates", release)
			p.Packages, p.SecurityOnly = nil, false
		}
	}
	res := InstallJobResult{}
	var installErr, serr error
	for round := 1; ; round++ {
		env.Logf("installing with %s (packages=%v security_only=%v)", d.Name(), p.Packages, p.SecurityOnly)
		env.SetPhase(model.PhaseInstalling)
		var got osdriver.InstallResult
		var err error
		if len(p.Files) > 0 && round == 1 {
			// Cached package files (Linux) install once, in the first round.
			got, err = installFromCache(env.WithProgress(ctx), env, raw, d, p.Files)
		}
		if len(p.Files) == 0 || len(p.Packages) > 0 {
			r, ierr := d.Install(env.WithProgress(osdriver.WithReleasever(ctx, release)), t, p)
			got.Installed = append(got.Installed, r.Installed...)
			got.Failed = append(got.Failed, r.Failed...)
			got.RebootRequired = got.RebootRequired || r.RebootRequired
			got.Duration += r.Duration
			err = errors.Join(err, ierr)
		}
		installErr = err
		res.Install.Installed = append(res.Install.Installed, got.Installed...)
		res.Install.Failed = got.Failed
		res.Install.RebootRequired = got.RebootRequired
		res.Rounds = round
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		// Re-scan even after a failed install: some packages may have changed.
		env.Logf("re-scanning")
		env.SetPhase(model.PhaseVerifying)
		res.After, serr = fullScan(ctx, env, srv.ID, raw)
		if !p.UntilCaughtUp || installErr != nil || serr != nil {
			break
		}
		if res.After.RebootRequired {
			if p.NoReboot {
				env.Logf("a reboot is required before anything else can be installed, and this run does not reboot")
				res.Remaining = pendingCount(res.After, p)
				break
			}
			boot, t2, err := rebootAndScan(ctx, env, srv, info, d, raw)
			raw = nil
			if err != nil {
				return res, err
			}
			raw, t = t2, env.Stream(t2)
			res.After = boot.After
		}
		res.Remaining = pendingCount(res.After, p)
		if res.Remaining == 0 {
			env.Logf("caught up after %d round(s)", round)
			break
		}
		if len(got.Installed) == 0 {
			env.Logf("round %d installed nothing and %d updates are still pending; stopping", round, res.Remaining)
			break
		}
		if round == model.MaxCatchUpRounds {
			env.Logf("%d updates are still pending after %d rounds; stopping", res.Remaining, round)
			break
		}
		env.Logf("%d updates still pending; starting round %d", res.Remaining, round+1)
	}
	if installErr != nil {
		res.Error = installErr.Error()
	}
	if err := installOutcome(res.Install, installErr); err != nil {
		return res, err
	}
	if serr != nil {
		return res, fmt.Errorf("re-scan after install: %w", serr)
	}
	if res.Remaining > 0 {
		return res, &incompleteError{fmt.Sprintf("%d updates installed, %d still pending after %d round(s)", len(res.Install.Installed), res.Remaining, res.Rounds)}
	}
	return res, nil
}

// pendingCount is how many updates the install would still apply.
func pendingCount(s *ScanSummary, p model.InstallParams) int {
	if p.SecurityOnly {
		return s.SecurityUpdates
	}
	return s.Updates
}

// rebootHandler reboots, waits for the server to come back, proves it
// really rebooted (boot time moved forward), then re-scans: Windows often
// surfaces new updates and clears its reboot flags only after a restart.
// A failed re-scan is retried on a new connection: a server that finishes
// installing updates can drop connections, or restart again, shortly after
// it first answers.
//
// Driver.Reboot is expected to return once the reboot is scheduled (e.g.
// "shutdown -r +0" in the background), so an error from it is a real
// failure such as a sudo denial, and fails the job immediately.
func (r *Runner) rebootHandler(ctx context.Context, job model.Job, env *Env) (any, error) {
	env.SetPhase(model.PhasePreparing)
	srv, err := env.Store.GetServer(ctx, job.ServerID)
	if err != nil {
		return nil, err
	}
	t, err := env.Connect(ctx, srv)
	if err != nil {
		return nil, err
	}
	info, d, err := pickDriver(ctx, env, t)
	if err != nil {
		t.Close()
		return nil, err
	}
	res, t2, err := rebootAndScan(ctx, env, srv, info, d, t)
	if t2 != nil {
		t2.Close()
	}
	if err != nil {
		if res.BootAfter.IsZero() {
			return nil, err
		}
		return res, err
	}
	return res, nil
}

// rebootAndScan reboots over t (which it closes), waits for a newer boot
// time, then scans until the server can list its updates again. On success
// it returns the new connection, which the caller closes.
func rebootAndScan(ctx context.Context, env *Env, srv model.Server, info osdriver.OSInfo, d osdriver.Driver, t transport.Transport) (RebootJobResult, transport.Transport, error) {
	cfg := env.runner.cfg
	var res RebootJobResult
	before, err := bootTime(ctx, t, info.Family)
	if err != nil {
		t.Close()
		return res, nil, fmt.Errorf("read boot time: %w", err)
	}
	cb := env.prepareCallback(ctx, srv, info.Family, t)
	defer cb.forget(ctx) // the token is useless once this reboot is over
	env.Logf("last boot %s; rebooting", before.Format(time.RFC3339))
	env.SetPhase(model.PhaseRebooting)
	issued := time.Now()
	err = d.Reboot(ctx, env.Stream(t))
	t.Close()
	if err != nil {
		return res, nil, fmt.Errorf("reboot: %w", err)
	}
	env.SetPhase(model.PhaseWaitingBoot)

	limit := cfg.RebootTimeout
	if info.Family == "windows" {
		limit = cfg.RebootTimeoutWindows
	}
	deadline := time.Now().Add(limit)
	wait := cfg.RebootInitialWait
	backoff := cfg.RebootPollMin
	scans, scanErr := 0, error(nil)
	for attempt := 1; ; attempt++ {
		sig, ok := env.waitForBack(ctx, min(wait, time.Until(deadline)), srv, before, cb)
		if !ok {
			return res, nil, ctx.Err()
		}
		if sig.source != "" && res.Signal == "" {
			res.Signal, res.RebootNeeded = sig.source, sig.needed
			env.Logf("%s reports the server is back (booted %s)", sig.source, sig.boot.Format(time.RFC3339))
		}
		after, t2, err := tryBootTime(ctx, env, srv, info.Family)
		switch {
		case err != nil:
			env.Logf("attempt %d: not reachable yet (%v)", attempt, err)
		// Small tolerance: Linux boot time is computed from our clock minus
		// /proc/uptime, which jitters by a second or so between reads.
		case !after.After(before.Add(5 * time.Second)):
			env.Logf("attempt %d: still up from previous boot; waiting", attempt)
			t2.Close()
		default:
			env.Logf("back up; booted %s", after.Format(time.RFC3339))
			env.SetPhase(model.PhaseVerifying)
			res.BootBefore, res.BootAfter = before, after
			if scans == 0 {
				res.Downtime = time.Since(issued).Round(time.Second).String()
				// A slow boot must not use up the time for the re-scan.
				if d := time.Now().Add(rebootScanGrace); limit > rebootScanGrace && d.After(deadline) {
					deadline = d
				}
				backoff = cfg.RebootPollMin
			}
			scans++
			res.After, scanErr = fullScan(ctx, env, srv.ID, t2)
			if scanErr == nil {
				cb.finish(ctx, env, t2, info.Family)
				return res, t2, nil
			}
			t2.Close()
			var sub *osdriver.SubscriptionError
			var wu *osdriver.WindowsUpdateError
			isWU := errors.As(scanErr, &wu)
			// Waiting does not fix a search that could not get updates.
			if errors.As(scanErr, &sub) || (isWU && !wu.NotReady()) || ctx.Err() != nil {
				return res, nil, fmt.Errorf("re-scan after reboot: %w", scanErr)
			}
			// An update service that is not ready yet is waited for until the
			// reboot timeout; anything else (a dropped connection) gets a few
			// scans. The reboot only counts once updates can be listed.
			if !isWU && scans >= rebootScanTries {
				return res, nil, fmt.Errorf("re-scan after reboot: %w", scanErr)
			}
			env.Logf("re-scan %d of %d failed, trying again: %v", scans, rebootScanTries, scanErr)
		}
		if !time.Now().Before(deadline) {
			if scanErr != nil {
				return res, nil, fmt.Errorf("re-scan after reboot: %w", scanErr)
			}
			return res, nil, fmt.Errorf("server did not come back (with a new boot time) within %s", limit)
		}
		wait = backoff
		backoff = min(backoff*2, cfg.RebootPollMax)
	}
}

// After a reboot, the re-scan gets up to rebootScanTries tries, and at least
// rebootScanGrace from the moment the server is back.
const (
	rebootScanTries = 5
	rebootScanGrace = 5 * time.Minute
)

func tryBootTime(ctx context.Context, env *Env, srv model.Server, family string) (time.Time, transport.Transport, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := env.Connect(cctx, srv)
	if err != nil {
		return time.Time{}, nil, err
	}
	bt, err := bootTime(cctx, t, family)
	if err != nil {
		t.Close()
		return time.Time{}, nil, err
	}
	return bt, t, nil
}

// Scripts used to read the last boot time.
const (
	linuxUptimeScript   = "cat /proc/uptime"
	windowsBootScript   = "[Console]::Out.Write((Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o'))"
	bootCommandDeadline = 30 * time.Second
)

// bootTime returns when the server last booted. Linux reports seconds
// since boot, so we subtract from our clock; Windows reports the instant.
func bootTime(ctx context.Context, t transport.Transport, family string) (time.Time, error) {
	if family == "windows" {
		res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: windowsBootScript, Timeout: bootCommandDeadline})
		if err != nil {
			return time.Time{}, err
		}
		if res.ExitCode != 0 {
			return time.Time{}, fmt.Errorf("exit %d: %s", res.ExitCode, transport.ErrorText(res.Stderr))
		}
		return parseWindowsBoot(string(res.Stdout))
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Script: linuxUptimeScript, Timeout: bootCommandDeadline})
	if err != nil {
		return time.Time{}, err
	}
	if res.ExitCode != 0 {
		return time.Time{}, fmt.Errorf("exit %d: %s", res.ExitCode, transport.ErrorText(res.Stderr))
	}
	up, err := parseUptime(string(res.Stdout))
	if err != nil {
		return time.Time{}, err
	}
	return time.Now().Add(-up), nil
}

// parseUptime reads the first field of /proc/uptime ("12345.67 98765.43").
func parseUptime(s string) (time.Duration, error) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, fmt.Errorf("empty /proc/uptime")
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/uptime %q: %w", f[0], err)
	}
	return time.Duration(secs * float64(time.Second)), nil
}

func parseWindowsBoot(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, fmt.Errorf("parse LastBootUpTime %q: %w", strings.TrimSpace(s), err)
	}
	return t, nil
}

// sleepCtx sleeps for d or until ctx is done; false means cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return true
	case <-ctx.Done():
		return false
	}
}
