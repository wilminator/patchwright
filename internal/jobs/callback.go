package jobs

import (
	"context"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/callback"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// RebootCallbacks is the opt-in "server is back" callback (internal/callback).
type RebootCallbacks interface {
	IsEnabled(ctx context.Context, serverID int64) bool
	Prepare(ctx context.Context, serverID, jobID int64, family string) (*callback.Handle, error)
	Poll(ctx context.Context, h *callback.Handle) (callback.Report, bool, error)
	Forget(ctx context.Context, h *callback.Handle)
}

// AgentBootFunc returns the boot time and reboot-needed flag an agent sent
// when it last connected, if the server has an agent.
type AgentBootFunc func(ctx context.Context, serverID int64) (boot time.Time, needed *bool, ok bool)

// rebootCallback is one reboot's callback; the zero value (nil) does nothing.
type rebootCallback struct {
	svc RebootCallbacks
	h   *callback.Handle
}

// prepareCallback installs the run-once script when the callback is on for
// this server. Any problem is logged and the reboot carries on with polling:
// a callback must never be the reason a reboot fails.
func (env *Env) prepareCallback(ctx context.Context, srv model.Server, family string, t transport.Transport) *rebootCallback {
	svc := env.runner.cfg.Callbacks
	if svc == nil || !svc.IsEnabled(ctx, srv.ID) {
		return nil
	}
	h, err := svc.Prepare(ctx, srv.ID, env.job.ID, family)
	if err != nil {
		env.Logf("callback not used: %v", err)
		return nil
	}
	res, err := t.Run(ctx, callbackCommand(family, h.Install, 2*time.Minute))
	switch {
	case err != nil:
		env.Logf("callback not installed (%v); polling instead", err)
	case res.ExitCode == 3:
		env.Logf("callback not installed (this server has no systemd); polling instead")
	case res.ExitCode != 0:
		env.Logf("callback not installed (exit %d: %s); polling instead", res.ExitCode, transport.ErrorText(res.Stderr))
	default:
		env.Logf("callback installed: the server will report back after it restarts")
		return &rebootCallback{svc: svc, h: h}
	}
	svc.Forget(ctx, h)
	return nil
}

func callbackCommand(family, script string, timeout time.Duration) transport.Command {
	if family == "windows" {
		return transport.Command{Shell: transport.PowerShell, Script: script, Timeout: timeout}
	}
	return transport.Command{Shell: transport.POSIX, Script: script, Sudo: true, Timeout: timeout}
}

func (c *rebootCallback) forget(ctx context.Context) {
	if c != nil {
		c.svc.Forget(context.WithoutCancel(ctx), c.h)
	}
}

// finish checks that the script removed itself, removes it if not, and
// invalidates the token.
func (c *rebootCallback) finish(ctx context.Context, env *Env, t transport.Transport, family string) {
	if c == nil {
		return
	}
	res, err := t.Run(ctx, callbackCommand(family, c.h.Check, time.Minute))
	if err != nil {
		env.Logf("could not check that the callback removed itself: %v", err)
		return
	}
	if !strings.Contains(string(res.Stdout), "present") {
		env.Logf("callback removed itself")
		return
	}
	if res, err = t.Run(ctx, callbackCommand(family, c.h.Remove, time.Minute)); err != nil || res.ExitCode != 0 {
		env.Logf("callback is still on the server and could not be removed (%v); remove it by hand (see docs/reboot-callback.md)", err)
		return
	}
	env.Logf("callback had not removed itself; removed by Patchwright")
}

// backSignal is what ended a wait early.
type backSignal struct {
	source string // "callback", "agent" or ""
	boot   time.Time
	needed *bool
}

const signalPoll = 3 * time.Second

// waitForBack sleeps up to d, but returns early when the callback script or
// the server's agent reports a boot newer than before. ok is false only when
// ctx ended. The signal only replaces the reachability wait: the caller still
// connects, checks the boot time and re-scans.
func (env *Env) waitForBack(ctx context.Context, d time.Duration, srv model.Server, before time.Time, cb *rebootCallback) (backSignal, bool) {
	cfg := env.runner.cfg
	if cb == nil && cfg.AgentBoot == nil {
		return backSignal{}, sleepCtx(ctx, d)
	}
	end := time.Now().Add(d)
	for {
		if cb != nil {
			if r, ok, err := cb.svc.Poll(ctx, cb.h); err == nil && ok && r.BootTime.After(before.Add(5*time.Second)) {
				return backSignal{"callback", r.BootTime, r.RebootNeeded}, true
			}
		}
		if cfg.AgentBoot != nil {
			if b, needed, ok := cfg.AgentBoot(ctx, srv.ID); ok && b.After(before.Add(5*time.Second)) {
				return backSignal{"agent", b, needed}, true
			}
		}
		left := time.Until(end)
		if left <= 0 {
			return backSignal{}, ctx.Err() == nil
		}
		if !sleepCtx(ctx, min(left, signalPoll)) {
			return backSignal{}, false
		}
	}
}
