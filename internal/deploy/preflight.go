package deploy

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot/undo"
)

// Protection levels a preflight reports. The first four mirror
// snapshot.Level; "skipped" means the plan itself takes no snapshots.
const (
	ProtectionFull     = "full"     // a real snapshot restores the whole system
	ProtectionPackage  = "package"  // package versions only: not a real snapshot
	ProtectionNone     = "none"     // nothing can snapshot the server
	ProtectionDisabled = "disabled" // its snapshot policy is none: an explicit opt-out
	ProtectionSkipped  = "skipped"  // the plan's snapshot mode is skip: an explicit opt-out
)

// Safety answers the two questions behind the "cannot be undone" gate. The
// real implementation lives in internal/server (it needs the snapshot
// service, the transports and the update inventory).
type Safety interface {
	// Protection says what the deployment's snapshot step would give the
	// server: a ProtectionXxx level and a human detail. ctx carries the
	// plan's "snapshot all" override (SnapshotAllFrom).
	Protection(ctx context.Context, serverID int64) (level, detail string, err error)
	// Undo says whether the updates an install with params would apply can
	// be put back by reinstalling the old versions.
	Undo(ctx context.Context, serverID int64, params model.InstallParams) (undo.Report, error)
}

// ServerPreflight is what one server would get from a deployment of a plan.
type ServerPreflight struct {
	ServerID         int64  `json:"server_id"`
	Name             string `json:"name"`
	Protection       string `json:"protection"`
	ProtectionDetail string `json:"protection_detail,omitempty"`
	// Undo is set when there is no full snapshot, so the old package
	// versions are the only way back. nil when a full snapshot protects it.
	Undo *undo.Report `json:"undo,omitempty"`
	// Blocked is true when the server has no full snapshot (and has not
	// opted out) and its updates cannot all be undone. A blocked server does
	// not install unless the deployment was started with an acknowledgment
	// for it.
	Blocked bool `json:"blocked"`
	// Reason explains Blocked in words.
	Reason string `json:"reason,omitempty"`
	// Error is set when the check itself failed (for example the server was
	// unreachable). The server is not marked blocked; the install would fail
	// on the same problem.
	Error string `json:"error,omitempty"`
}

// Preflight checks one server of plan.
//
// Opt-outs are respected: a plan that takes no snapshots, and a server whose
// snapshot policy is none, never block. Everything else with a full snapshot
// is fine too. Only "no full snapshot and the updates cannot all be undone"
// blocks, because that is the case where a failed update is unrecoverable.
func (o *Orchestrator) Preflight(ctx context.Context, plan DeploymentPlan, serverID int64) (ServerPreflight, error) {
	out := ServerPreflight{ServerID: serverID}
	if o.Inventory != nil {
		if s, err := o.Inventory.GetServer(ctx, serverID); err == nil {
			out.Name = s.Name
		}
	}
	if plan.EffectiveSnapshotMode() == SnapshotSkip {
		out.Protection, out.ProtectionDetail = ProtectionSkipped, "the plan takes no snapshots"
		return out, nil
	}
	if o.Safety == nil {
		out.Protection = ProtectionFull
		return out, nil
	}
	if plan.EffectiveSnapshotMode() == SnapshotAll {
		ctx = WithSnapshotAll(ctx)
	}
	level, detail, err := o.Safety.Protection(ctx, serverID)
	if err != nil {
		return out, fmt.Errorf("check snapshot protection: %w", err)
	}
	out.Protection, out.ProtectionDetail = level, detail
	if level == ProtectionFull || level == ProtectionDisabled {
		return out, nil
	}
	rep, err := o.Safety.Undo(ctx, serverID, plan.Install)
	if err != nil {
		return out, fmt.Errorf("check whether the updates can be undone: %w", err)
	}
	out.Undo = &rep
	if !rep.Undoable() {
		out.Blocked = true
		what := "there is no snapshot of the whole system"
		if level == ProtectionPackage {
			what = "only a package-level snapshot is possible, not a snapshot of the whole system"
		}
		out.Reason = what + ", and " + rep.Summary()
	}
	return out, nil
}

// PreflightPlan checks every target server of plan, a few at a time.
func (o *Orchestrator) PreflightPlan(ctx context.Context, plan DeploymentPlan, targets []int64) []ServerPreflight {
	out := make([]ServerPreflight, len(targets))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, id := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			pf, err := o.Preflight(ctx, plan, id)
			if err != nil {
				pf.Error = err.Error()
			}
			out[i] = pf
		}()
	}
	wg.Wait()
	return out
}

// Acknowledged reports whether the deployment was started with an explicit
// go-ahead for installing on serverID without a real snapshot.
func (d Deployment) Acknowledged(serverID int64) bool {
	return slices.Contains(d.AckUnprotected, serverID)
}
