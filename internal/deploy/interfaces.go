package deploy

import (
	"context"
	"errors"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// The interfaces below are the seams between this package and the rest of
// Patchwright. Each is as small as the orchestrator needs, so tests can
// fake it in a few lines and the real implementations (internal/jobs,
// internal/snapshot, internal/store) only need a thin adapter.

// JobRunner enqueues jobs and waits for them to finish. internal/jobs
// implements it on top of River.
//
// Enqueue receives a Job with Kind, ServerID, Params and RequestedBy set and
// returns it with its ID. Wait blocks until the job reaches a terminal
// status (succeeded/failed/cancelled) or ctx ends. Wait must work for a job
// enqueued by a previous process: that is how resume avoids enqueueing the
// same install twice.
type JobRunner interface {
	Enqueue(ctx context.Context, j model.Job) (model.Job, error)
	Wait(ctx context.Context, jobID int64) (model.Job, error)
}

// Snapshotter takes and reverts VM snapshots. internal/snapshot implements
// it by finding the server's provider: its hypervisor/cloud target if it
// has one, otherwise the OS-level provider (snapper, LVM, System Restore,
// ... run on the server itself). label is a human-readable name such as
// "patchwright-deploy-42".
//
// Take wraps ErrSnapshotUnavailable when no provider can protect the
// server at all, so the plan's SnapshotRequired option can decide.
type Snapshotter interface {
	Take(ctx context.Context, serverID int64, label string) (snapshotID int64, err error)
	Revert(ctx context.Context, snapshotID int64) error
}

// ErrSnapshotUnavailable means no snapshot source exists for a server:
// no hypervisor/cloud target, and no usable OS-level method.
var ErrSnapshotUnavailable = errors.New("no snapshot available for this server")

// ErrSnapshotDisabled means the server's snapshot policy is "none": nobody
// asked for it to be snapshotted. Unlike ErrSnapshotUnavailable it is never
// a failure, whatever the plan's SnapshotRequired says.
var ErrSnapshotDisabled = errors.New("snapshots are turned off for this server")

// Connector opens a transport to a server so validation scripts and
// built-in checks can run on it. The returned server tells the validator
// the OS family (which shell to use) and the address (for TCP/HTTP checks).
// The caller closes the transport.
type Connector interface {
	Connect(ctx context.Context, serverID int64) (transport.Transport, model.Server, error)
}

// Inventory is the slice of store.Store the orchestrator needs: target
// resolution (groups → servers), the reboot dependency graph, and the
// server's "reboot required" flag that a scan job refreshes. *store.PG
// satisfies it directly.
type Inventory interface {
	GetServer(ctx context.Context, id int64) (model.Server, error)
	GetGroup(ctx context.Context, id int64) (model.Group, error)
	// ListGroups gives group members for dependency rules with group ends,
	// and the HA-cluster settings.
	ListGroups(ctx context.Context) ([]model.Group, error)
	ListRebootDependencies(ctx context.Context, serverID *int64) ([]model.RebootDependency, error)
}

// rebootGraph returns the reboot dependency rules expanded to plain server
// edges (group ends become their current members), plus all groups.
func rebootGraph(ctx context.Context, inv Inventory) ([]model.RebootDependency, []model.Group, error) {
	deps, err := inv.ListRebootDependencies(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	groups, err := inv.ListGroups(ctx)
	if err != nil {
		return nil, nil, err
	}
	members := make(map[int64][]int64, len(groups))
	for _, g := range groups {
		members[g.ID] = g.ServerIDs
	}
	return model.ExpandRebootDependencies(deps, members), groups, nil
}

// Auditor records admin and operator actions. store.Store satisfies it.
type Auditor interface {
	Audit(ctx context.Context, e model.AuditEntry) error
}

// BaselineResolver applies version baselines and holds to install jobs.
// internal/baseline.Service implements it. A nil resolver leaves plans
// exactly as written.
type BaselineResolver interface {
	// PinRevisions returns, per server, the baseline revisions that reach it now.
	PinRevisions(ctx context.Context, serverIDs []int64) (map[int64]map[int64]int, error)
	// Prepare returns the install parameters a server's job runs with. An
	// error means the server must fail before anything changes; nothing
	// means there is no install left to run.
	Prepare(ctx context.Context, deploymentID, serverID int64, p model.InstallParams, apply bool, pins map[int64]int) (out model.InstallParams, note string, nothing bool, err error)
}

// DeploymentPublisher is told when a deployment finishes successfully, so
// that what it installed can be published as a new baseline revision.
// internal/server wires it to the baseline service.
type DeploymentPublisher interface {
	Succeeded(ctx context.Context, d Deployment)
}
