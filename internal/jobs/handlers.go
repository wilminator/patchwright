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
	r := store.ScanResult{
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
	defer raw.Close()
	t := env.Stream(raw)

	info, d, err := pickDriver(ctx, env, raw)
	if err != nil {
		return nil, err
	}
	if info.Family == "windows" {
		// The worker's log lines (what is downloading, what failed and why).
		ctx = osdriver.WithWindowsProgress(windowsUpdateContext(ctx, env, srv.ID), env.Output)
	}
	env.Logf("installing with %s (packages=%v security_only=%v)", d.Name(), p.Packages, p.SecurityOnly)
	res := InstallJobResult{}
	res.Install, err = d.Install(env.WithProgress(ctx), t, p)
	installErr := err
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	// Re-scan even after a failed install: some packages may have changed.
	env.Logf("re-scanning")
	env.SetPhase(model.PhaseVerifying)
	after, serr := fullScan(ctx, env, srv.ID, raw)
	res.After = after
	if installErr != nil {
		res.Error = installErr.Error()
	}
	if err := installOutcome(res.Install, installErr); err != nil {
		return res, err
	}
	if serr != nil {
		return res, fmt.Errorf("re-scan after install: %w", serr)
	}
	return res, nil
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
	cfg := r.cfg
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
	before, err := bootTime(ctx, t, info.Family)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("read boot time: %w", err)
	}
	env.Logf("last boot %s; rebooting", before.Format(time.RFC3339))
	env.SetPhase(model.PhaseRebooting)
	issued := time.Now()
	err = d.Reboot(ctx, env.Stream(t))
	t.Close()
	if err != nil {
		return nil, fmt.Errorf("reboot: %w", err)
	}
	env.SetPhase(model.PhaseWaitingBoot)

	deadline := time.Now().Add(cfg.RebootTimeout)
	wait := cfg.RebootInitialWait
	backoff := cfg.RebootPollMin
	res := RebootJobResult{BootBefore: before}
	scans, scanErr := 0, error(nil)
	for attempt := 1; ; attempt++ {
		if !sleepCtx(ctx, min(wait, time.Until(deadline))) {
			return nil, ctx.Err()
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
			res.BootAfter = after
			if scans == 0 {
				res.Downtime = time.Since(issued).Round(time.Second).String()
				// A slow boot must not use up the time for the re-scan.
				if d := time.Now().Add(rebootScanGrace); cfg.RebootTimeout > rebootScanGrace && d.After(deadline) {
					deadline = d
				}
				backoff = cfg.RebootPollMin
			}
			scans++
			res.After, scanErr = fullScan(ctx, env, srv.ID, t2)
			t2.Close()
			if scanErr == nil {
				return res, nil
			}
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			if scans >= rebootScanTries {
				return res, fmt.Errorf("re-scan after reboot: %w", scanErr)
			}
			env.Logf("re-scan %d of %d failed, trying again: %v", scans, rebootScanTries, scanErr)
		}
		if !time.Now().Before(deadline) {
			if scanErr != nil {
				return res, fmt.Errorf("re-scan after reboot: %w", scanErr)
			}
			return nil, fmt.Errorf("server did not come back (with a new boot time) within %s", cfg.RebootTimeout)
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
