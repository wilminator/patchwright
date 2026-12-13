package jobs

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
)

// NativeLocks records which native locks Patchwright has set on a server,
// so that it removes only its own later. internal/baseline implements it.
type NativeLocks interface {
	Applied(ctx context.Context, serverID int64, set, cleared []osdriver.LockItem) error
}

// SetNativeLocks turns on recording of lock jobs. Without it a lock job
// still runs but nothing remembers what it set.
func (r *Runner) SetNativeLocks(n NativeLocks) {
	r.mu.Lock()
	r.locks = n
	r.mu.Unlock()
}

func (r *Runner) nativeLocks() NativeLocks {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.locks
}

// LockParams is the payload of a lock job.
type LockParams struct {
	Set   []osdriver.LockItem `json:"set,omitempty"`
	Clear []osdriver.LockItem `json:"clear,omitempty"`
}

// LockJobResult is the result stored on a lock job.
type LockJobResult struct {
	Set     int                 `json:"set"`
	Cleared int                 `json:"cleared"`
	Failed  []osdriver.LockFail `json:"failed,omitempty"`
}

func lockHandler(r *Runner) Handler {
	return func(ctx context.Context, job model.Job, env *Env) (any, error) {
		var p LockParams
		if err := json.Unmarshal(job.Params, &p); err != nil || len(p.Set)+len(p.Clear) == 0 {
			return nil, fmt.Errorf("bad lock params: %v", err)
		}
		env.SetPhase(model.PhasePreparing)
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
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
			ctx = windowsUpdateContext(ctx, env, srv.ID)
		}
		lk, ok := d.(osdriver.Locker)
		if !ok {
			return nil, fmt.Errorf("%s cannot set native locks", d.Name())
		}
		env.Logf("native locks with %s: %d to set, %d to clear", d.Name(), len(p.Set), len(p.Clear))
		failed := map[osdriver.LockItem]bool{}
		var res LockJobResult
		run := func(items []osdriver.LockItem, set bool) ([]osdriver.LockItem, error) {
			if len(items) == 0 {
				return nil, nil
			}
			f := lk.RemoveLocks
			if set {
				f = lk.ApplyLocks
			}
			lr, err := f(env.WithProgress(ctx), t, items)
			for _, x := range lr.Failed {
				failed[x.Item] = true
				res.Failed = append(res.Failed, x)
				env.Logf("%s %s: %s", x.Item.Kind, x.Item.Name, x.Error)
			}
			var done []osdriver.LockItem
			for _, it := range items {
				if !failed[it] {
					done = append(done, it)
				}
			}
			return done, err
		}
		set, serr := run(p.Set, true)
		cleared, cerr := run(p.Clear, false)
		res.Set, res.Cleared = len(set), len(cleared)
		if rec := r.nativeLocks(); rec != nil && (len(set)+len(cleared) > 0) {
			if err := rec.Applied(context.WithoutCancel(ctx), srv.ID, set, cleared); err != nil {
				env.Logf("recording native locks: %v", err)
			}
		}
		if serr != nil {
			return res, serr
		}
		if cerr != nil {
			return res, cerr
		}
		if len(res.Failed) > 0 {
			return res, fmt.Errorf("%d native lock(s) could not be changed: %s: %s", len(res.Failed), res.Failed[0].Item.Name, res.Failed[0].Error)
		}
		return res, nil
	}
}
