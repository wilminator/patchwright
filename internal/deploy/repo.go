package deploy

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors returned by Repo implementations.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

// Repo is the persistence contract for this package. *PG implements it on
// Postgres; MemRepo implements it in memory for tests. Keeping it an
// interface is what lets the orchestrator tests simulate a crash: a second
// orchestrator built on the same MemRepo must resume the first one's run.
type Repo interface {
	ListPlans(ctx context.Context) ([]DeploymentPlan, error)
	GetPlan(ctx context.Context, id int64) (DeploymentPlan, error)
	CreatePlan(ctx context.Context, p DeploymentPlan) (DeploymentPlan, error)
	UpdatePlan(ctx context.Context, p DeploymentPlan) (DeploymentPlan, error)
	DeletePlan(ctx context.Context, id int64) error

	ListScripts(ctx context.Context) ([]ValidationScript, error) // latest version of each live script
	// GetScript returns the latest version, or an exact one when version > 0.
	// Pinned versions of deleted scripts stay readable so running plans can
	// still resolve them.
	GetScript(ctx context.Context, id int64, version int) (ValidationScript, error)
	ListScriptVersions(ctx context.Context, id int64) ([]ValidationScript, error)
	CreateScript(ctx context.Context, s ValidationScript) (ValidationScript, error) // version 1
	AddScriptVersion(ctx context.Context, s ValidationScript) (ValidationScript, error)
	DeleteScript(ctx context.Context, id int64) error
	// UpsertBuiltinScript creates the built-in with s.BuiltinKey, or adds a
	// new version when its text or settings changed (see builtin.go).
	UpsertBuiltinScript(ctx context.Context, s ValidationScript) error

	CreateDeployment(ctx context.Context, d Deployment) (Deployment, error) // also inserts d.Servers
	GetDeployment(ctx context.Context, id int64) (Deployment, error)        // with Servers
	ListDeployments(ctx context.Context, limit int) ([]Deployment, error)   // newest first, no Servers
	// ListActiveDeployments returns pending, running and cancelling runs:
	// the work an orchestrator should claim on startup and on every poll.
	ListActiveDeployments(ctx context.Context) ([]Deployment, error)
	// SetDeploymentStatus moves a run to status. When from is non-empty the
	// update only applies if the current status is one of from (a
	// compare-and-set), returning ErrConflict otherwise.
	SetDeploymentStatus(ctx context.Context, id int64, status DeploymentStatus, errMsg string, from ...DeploymentStatus) error
	SaveServerRun(ctx context.Context, deploymentID int64, r ServerRun) error

	ListSchedules(ctx context.Context) ([]Schedule, error)
	GetSchedule(ctx context.Context, id int64) (Schedule, error)
	CreateSchedule(ctx context.Context, s Schedule) (Schedule, error)
	UpdateSchedule(ctx context.Context, s Schedule) (Schedule, error)
	DeleteSchedule(ctx context.Context, id int64) error
	// MarkScheduleRun records a firing and the next due time.
	MarkScheduleRun(ctx context.Context, id int64, ranAt time.Time, deploymentID *int64, next *time.Time) error
}

// Locker gives one orchestrator replica exclusive ownership of a key (a
// deployment, or the scheduler). On Postgres this is a session-level
// advisory lock held on a dedicated connection: if the replica dies, the
// connection drops and the lock is released automatically, so another
// replica can resume the run. TryLock never blocks.
type Locker interface {
	TryLock(ctx context.Context, key int64) (unlock func(), ok bool, err error)
}

// Lock keys. Advisory locks share one 64-bit namespace per database, so
// we put deploy's keys in a high range unlikely to clash with other
// packages: 0x5057_0000_0000_0000 ("PW") | kind << 40 | id.
const (
	lockKeyBase       int64 = 0x5057 << 48
	lockKindScheduler int64 = 1 << 40
	lockKindDeploy    int64 = 2 << 40
)

func deploymentLockKey(id int64) int64 { return lockKeyBase | lockKindDeploy | id }

// SchedulerLockKey is the advisory lock that elects the single scheduling
// replica.
const SchedulerLockKey = lockKeyBase | lockKindScheduler
