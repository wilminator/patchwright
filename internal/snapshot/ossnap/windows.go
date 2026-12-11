package ossnap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
)

// winWorkRoot holds the scheduled-task workers (same root the Windows
// install driver uses).
const winWorkRoot = `C:\ProgramData\Patchwright`

func (p *Provider) winCreate(ctx context.Context, t transport.Transport, caps Capabilities, ref *snapshot.SnapshotRef) error {
	f := caps.win
	switch caps.Best.Method {
	case MethodRestorePoint:
		out, err := runPS(ctx, t, "restore-create", map[string]any{
			"name": ref.Name, "enable": !f.RestoreEnabled && p.Settings.EnableSystemProtection,
		})
		if err != nil {
			return fmt.Errorf("create restore point: %w", err)
		}
		var v struct {
			Sequence int `json:"sequence"`
		}
		if err := json.Unmarshal(out, &v); err != nil || v.Sequence <= 0 {
			return fmt.Errorf("create restore point: unexpected result %s", out)
		}
		ref.ID = strconv.Itoa(v.Sequence)
		return nil

	case MethodKBUninstall:
		vss := p.Settings.WindowsVSS && f.VSS && f.ProductType != 1
		out, err := runPS(ctx, t, "kb-list", map[string]any{"vss": vss})
		if err != nil {
			return fmt.Errorf("record installed updates: %w", err)
		}
		var v struct {
			KBs      []string `json:"kbs"`
			ShadowID string   `json:"shadowId"`
		}
		if err := json.Unmarshal(out, &v); err != nil {
			return fmt.Errorf("record installed updates: %w", err)
		}
		ref.ID = "kb-baseline"
		ref.Extra["kbs"] = strings.Join(v.KBs, ",")
		if v.ShadowID != "" {
			ref.Extra["vss_shadow_id"] = v.ShadowID
		}
		return nil
	}
	return fmt.Errorf("os snapshot: method %q is not a Windows method", caps.Best.Method)
}

func (p *Provider) winRevert(ctx context.Context, t transport.Transport, ref snapshot.SnapshotRef) (revertPlan, error) {
	switch method(ref) {
	case MethodRestorePoint:
		task := winTask{name: ref.Name, worker: "restore-worker"}
		if err := p.startTask(ctx, t, task, map[string]any{"sequence": ref.ID}); err != nil {
			return revertPlan{}, fmt.Errorf("start System Restore: %w", err)
		}
		return revertPlan{
			reboot: true, selfReboots: true,
			// If Restore-Computer failed, the worker wrote result.json
			// and the computer will not restart: stop waiting.
			stillUp: func(ctx context.Context, t transport.Transport) error {
				res, done, err := pollTask(ctx, t, task)
				if err != nil || !done {
					return nil // can't tell yet; keep waiting
				}
				return fmt.Errorf("System Restore did not start: %s", taskError(res))
			},
			verify: func(ctx context.Context, t transport.Transport) error {
				defer cleanupTask(ctx, t, task)
				out, err := runPS(ctx, t, "restore-verify", nil)
				if err != nil {
					return fmt.Errorf("check restore status: %w", err)
				}
				var v struct {
					Status int `json:"status"`
				}
				if err := json.Unmarshal(out, &v); err != nil {
					return fmt.Errorf("check restore status: %w", err)
				}
				switch v.Status {
				case 1:
					return nil
				case 2:
					return errors.New("System Restore was interrupted; the computer is not reverted")
				default:
					return errors.New("System Restore failed; Windows reverted its changes and the computer is not reverted")
				}
			},
		}, nil

	case MethodKBUninstall:
		var baseline []string
		if s := ref.Extra["kbs"]; s != "" {
			baseline = strings.Split(s, ",")
		}
		task := winTask{name: ref.Name, worker: "kb-worker"}
		if err := p.startTask(ctx, t, task, map[string]any{"baseline": baseline}); err != nil {
			return revertPlan{}, fmt.Errorf("start update uninstall: %w", err)
		}
		res, err := p.waitTask(ctx, t, task)
		cleanupTask(ctx, t, task)
		if err != nil {
			return revertPlan{}, err
		}
		failed, reboot, err := parseKBResults(res)
		if err != nil {
			return revertPlan{}, err
		}
		if !reboot {
			return revertPlan{}, failed
		}
		// Uninstalls finish during the restart; report failures after it,
		// so the host is not left half-uninstalled and un-restarted.
		return revertPlan{reboot: true, verify: func(context.Context, transport.Transport) error { return failed }}, nil
	}
	return revertPlan{}, fmt.Errorf("os snapshot: unknown Windows method %q", method(ref))
}

func (p *Provider) winDelete(ctx context.Context, t transport.Transport, ref snapshot.SnapshotRef) error {
	if id := ref.Extra["vss_shadow_id"]; id != "" {
		if _, err := runPS(ctx, t, "vss-delete", map[string]any{"id": id}); err != nil {
			return fmt.Errorf("delete shadow copy: %w", err)
		}
	}
	return nil
}

// wusa exit codes that mean "nothing left to do" for one KB.
const (
	wusaOK             = 0
	wusaRebootRequired = 3010
	wusaRebootStarted  = 1641
	wusaNotInstalled   = 2359303 // 0x00240007
)

// parseKBResults reads kb-worker's result.json. failed lists the KBs that
// could not be removed (nil if none); reboot says whether one is needed.
func parseKBResults(raw string) (failed error, reboot bool, err error) {
	var v struct {
		Error   string `json:"error"`
		Results []struct {
			KB       string `json:"kb"`
			ExitCode int    `json:"exitCode"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))), &v); err != nil {
		return nil, false, fmt.Errorf("update uninstall: bad result %q: %w", raw, err)
	}
	if v.Error != "" {
		return nil, false, fmt.Errorf("update uninstall: %s", v.Error)
	}
	var bad []string
	for _, r := range v.Results {
		switch r.ExitCode {
		case wusaOK, wusaNotInstalled:
		case wusaRebootRequired, wusaRebootStarted:
			reboot = true
		default:
			bad = append(bad, fmt.Sprintf("%s (wusa exit %d)", r.KB, r.ExitCode))
		}
	}
	if len(bad) > 0 {
		failed = fmt.Errorf("could not uninstall %s; servicing stack and some cumulative updates cannot be removed with wusa", strings.Join(bad, ", "))
	}
	return failed, reboot, nil
}

// ---- SYSTEM scheduled tasks ----

// winTask is one worker script run as SYSTEM. wusa.exe and
// Restore-Computer refuse to run in a remote session, so they run in a
// one-shot scheduled task, the same way the Windows install driver works.
type winTask struct {
	name   string // the snapshot name; unique per snapshot
	worker string // embedded script name
}

func (w winTask) dir() string    { return winWorkRoot + `\ossnap-` + w.name }
func (w winTask) script() string { return w.dir() + `\` + w.worker + ".ps1" }
func (w winTask) task() string   { return `Patchwright-ossnap-` + w.name }

func (p *Provider) startTask(ctx context.Context, t transport.Transport, w winTask, params any) error {
	src, err := winFS.ReadFile("winscripts/" + w.worker + ".ps1")
	if err != nil {
		return err
	}
	js, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if _, err := runPS(ctx, t, "task-prepare", map[string]string{"dir": w.dir()}); err != nil {
		return err
	}
	if err := t.Put(ctx, w.script(), bytes.NewReader(src), 0o600); err != nil {
		return fmt.Errorf("upload worker: %w", err)
	}
	if err := t.Put(ctx, w.dir()+`\params.json`, bytes.NewReader(js), 0o600); err != nil {
		return fmt.Errorf("upload params: %w", err)
	}
	_, err = runPS(ctx, t, "task-start", map[string]string{"task": w.task(), "script": w.script()})
	return err
}

func pollTask(ctx context.Context, t transport.Transport, w winTask) (string, bool, error) {
	out, err := runPS(ctx, t, "task-poll", map[string]string{"dir": w.dir()})
	if err != nil {
		return "", false, err
	}
	var v struct {
		Done   bool   `json:"done"`
		Result string `json:"result"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return "", false, err
	}
	return v.Result, v.Done, nil
}

// waitTask polls until the worker wrote result.json or ctx ends (the
// snapshot service bounds background work; uninstalling a cumulative
// update can take half an hour).
func (p *Provider) waitTask(ctx context.Context, t transport.Transport, w winTask) (string, error) {
	every := p.TaskPoll
	if every <= 0 {
		every = 10 * time.Second
	}
	for {
		res, done, err := pollTask(ctx, t, w)
		if err != nil {
			return "", fmt.Errorf("poll %s: %w", w.worker, err)
		}
		if done {
			return res, nil
		}
		if err := p.sleep(ctx, every); err != nil {
			return "", err
		}
	}
}

func cleanupTask(ctx context.Context, t transport.Transport, w winTask) {
	_, _ = runPS(context.WithoutCancel(ctx), t, "task-cleanup", map[string]string{"task": w.task(), "dir": w.dir()})
}

func taskError(raw string) string {
	var v struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &v) == nil && v.Error != "" {
		return v.Error
	}
	return strings.TrimSpace(raw)
}
