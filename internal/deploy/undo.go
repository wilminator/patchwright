package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// UndoChecker is an optional part of a Snapshotter: it tells, before
// anything is installed, whether the updates could be undone on a server.
// It returns an error wrapping ErrSnapshotUnavailable when they could not:
// nothing can snapshot the server, or (a *CannotUndoError) its only method
// reinstalls old package versions that are no longer downloadable.
type UndoChecker interface {
	CheckUndo(ctx context.Context, serverID int64, p model.InstallParams) error
}

// CannotUndoError lists the updates a package-level revert could not undo.
type CannotUndoError struct {
	Packages []string
	Total    int // updates checked
}

func (e *CannotUndoError) Error() string {
	names := strings.Join(e.Packages[:min(5, len(e.Packages))], ", ")
	if len(e.Packages) > 5 {
		names += ", ..."
	}
	return fmt.Sprintf("%d of %d updates cannot be undone, because the installed versions can no longer be downloaded (%s), and no disk snapshot is available",
		len(e.Packages), e.Total, names)
}

func (e *CannotUndoError) Unwrap() error { return ErrSnapshotUnavailable }

// UndoProblem is one server on which a deployment could not be undone.
type UndoProblem struct {
	ServerID int64    `json:"server_id"`
	Reason   string   `json:"reason"`
	Packages []string `json:"packages,omitempty"` // updates that cannot be undone; empty = no method at all
}

const (
	undoCheckParallel = 8
	undoCheckTimeout  = 2 * time.Minute
)

// UndoProblems returns the servers of plan p that would be refused because
// the plan requires a snapshot and the updates could not be undone there.
// unchecked are servers that could not be asked (unreachable, for example);
// the deployment checks them again and reports the error itself.
func (o *Orchestrator) UndoProblems(ctx context.Context, p DeploymentPlan, servers []int64) (problems []UndoProblem, unchecked []int64) {
	problems, unchecked = []UndoProblem{}, []int64{}
	uc, ok := o.Snapshots.(UndoChecker)
	if !ok || !p.Snapshot || !p.RequiresSnapshot() {
		return problems, unchecked
	}
	if p.EffectiveSnapshotMode() == SnapshotAll {
		ctx = WithSnapshotAll(ctx)
	}
	errs := make([]error, len(servers))
	sem := make(chan struct{}, undoCheckParallel)
	var wg sync.WaitGroup
	for i, id := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, undoCheckTimeout)
			defer cancel()
			errs[i] = uc.CheckUndo(cctx, id, p.Install)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		switch {
		case err == nil:
		case errors.Is(err, ErrSnapshotUnavailable):
			pr := UndoProblem{ServerID: servers[i], Reason: err.Error()}
			var cu *CannotUndoError
			if errors.As(err, &cu) {
				pr.Packages = cu.Packages
			}
			problems = append(problems, pr)
		default:
			unchecked = append(unchecked, servers[i])
		}
	}
	return problems, unchecked
}

// takeSnapshot protects one server before its install: first the check that
// the updates can be undone, then the snapshot itself.
func (r *run) takeSnapshot(ctx context.Context, serverID int64) (int64, error) {
	if r.o.Snapshots == nil {
		return 0, fmt.Errorf("%w: no snapshot provider is configured", ErrSnapshotUnavailable)
	}
	ctx = r.snapCtx(ctx)
	if uc, ok := r.o.Snapshots.(UndoChecker); ok {
		if err := uc.CheckUndo(ctx, serverID, r.d.Plan.Install); err != nil {
			return 0, fmt.Errorf("check that the updates can be undone: %w", err)
		}
	}
	return r.o.Snapshots.Take(ctx, serverID, fmt.Sprintf("patchwright-deploy-%d", r.d.ID))
}

// mayGoUnprotected reports whether the server may be patched without a
// snapshot, and who decided that.
func (p DeploymentPlan) mayGoUnprotected(serverID int64, startedBy string) (bool, string) {
	switch {
	case !p.RequiresSnapshot():
		return true, ""
	case slices.Contains(p.AcceptNoSnapshot, serverID):
		return true, " (accepted by " + startedBy + ")"
	}
	return false, ""
}
