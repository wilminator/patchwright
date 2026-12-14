// Package deploy is Patchwright's Phase 2 orchestration layer: it turns a
// saved DeploymentPlan into a Deployment run that drives every target server
// through snapshot → install → (reboot window) → reboot → validate → (revert).
//
// The package is deliberately built from small pieces that can be tested on
// their own:
//
//   - planner.go: a pure function that orders reboots into waves from the
//     reboot dependency graph (docs/architecture.md §2.2).
//   - orchestrator.go: the per-server state machine. It persists after every
//     transition so a restarted process can pick a run up where it stopped.
//   - validate.go: validation scripts and built-in health checks.
//   - schedule.go / scheduler.go: cron schedules with maintenance windows.
//   - pg.go: Postgres persistence; memrepo.go: an in-memory twin for tests.
//   - http.go: the REST endpoints under /api/v1.
//
// The orchestrator never talks to River, a hypervisor or SSH directly. It
// codes against the tiny interfaces in interfaces.go so the jobs, snapshot
// and transport packages can evolve independently.
package deploy

import (
	"context"
	"encoding/json"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// SnapshotMode is a plan's snapshot override.
type SnapshotMode string

const (
	SnapshotDefault SnapshotMode = "default"
	SnapshotAll     SnapshotMode = "all"
	SnapshotSkip    SnapshotMode = "skip"
)

// Valid reports whether m is a known mode.
func (m SnapshotMode) Valid() bool {
	return m == SnapshotDefault || m == SnapshotAll || m == SnapshotSkip
}

// EffectiveSnapshotMode resolves SnapshotMode, deriving it from Snapshot
// for plans that do not set it.
func (p DeploymentPlan) EffectiveSnapshotMode() SnapshotMode {
	switch {
	case p.SnapshotMode != "":
		return p.SnapshotMode
	case p.Snapshot:
		return SnapshotDefault
	}
	return SnapshotSkip
}

type snapAllKey struct{}

// WithSnapshotAll marks ctx so the Snapshotter snapshots servers whose
// policy is none too.
func WithSnapshotAll(ctx context.Context) context.Context {
	return context.WithValue(ctx, snapAllKey{}, true)
}

// SnapshotAllFrom reports whether WithSnapshotAll was applied.
func SnapshotAllFrom(ctx context.Context) bool { v, _ := ctx.Value(snapAllKey{}).(bool); return v }

// RebootMode says whether servers reboot as part of a deployment.
type RebootMode string

const (
	// RebootNever installs only. Useful for "patch now, reboot manually".
	RebootNever RebootMode = "never"
	// RebootIfRequired reboots only servers whose post-install scan reports
	// "reboot required". This is the usual choice: many Linux updates need
	// no reboot at all.
	RebootIfRequired RebootMode = "if_required"
	// RebootAlways reboots every server, e.g. to prove it still boots.
	RebootAlways RebootMode = "always"
)

// Valid reports whether m is a known mode.
func (m RebootMode) Valid() bool {
	return m == RebootNever || m == RebootIfRequired || m == RebootAlways
}

// ValidationRef points a plan at a validation script. Version 0 means
// "latest at the moment the deployment starts"; a positive number pins an
// exact version so an edit to the script cannot silently change what a
// scheduled deployment runs.
type ValidationRef struct {
	ScriptID int64 `json:"script_id"`
	Version  int   `json:"version"` // 0 = latest
	// Params are the script's settings for this use (see params.go); a
	// server's own values for the script win over them at run time.
	Params map[string]string `json:"params,omitempty"`
}

// CheckKind names a built-in validation check that needs no script.
type CheckKind string

const (
	CheckHostReachable  CheckKind = "host_reachable"  // a trivial command succeeds over the transport
	CheckServiceRunning CheckKind = "service_running" // Arg = service name
	CheckTCPPort        CheckKind = "tcp_port"        // Arg = port; dialed from the Patchwright server
	CheckHTTP200        CheckKind = "http_200"        // Arg = URL ({host} = server address); fetched from the Patchwright server
)

// BuiltinCheck is one built-in validation check.
type BuiltinCheck struct {
	Kind CheckKind `json:"kind"`
	Arg  string    `json:"arg,omitempty"`
}

// DeploymentPlan is a saved, reusable recipe. Starting it creates a
// Deployment, which keeps its own copy of the plan so later edits do not
// change a run that is already in flight.
type DeploymentPlan struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	Description     string  `json:"description"`
	TargetGroupIDs  []int64 `json:"target_group_ids"`
	TargetServerIDs []int64 `json:"target_server_ids"`

	// Snapshot takes a VM snapshot before installing, so a failed
	// validation can be undone with RevertOnFailure.
	Snapshot bool `json:"snapshot"`
	// SnapshotMode is the plan's override of the per-server/group snapshot
	// policies: "default" honours them, "all" snapshots every server even
	// where the policy is none, "skip" takes no snapshots. Empty (plans
	// saved before this existed) is derived from Snapshot. Saving a plan
	// keeps Snapshot in step (true unless "skip").
	SnapshotMode SnapshotMode `json:"snapshot_mode,omitempty"`
	// SnapshotRequired decides what happens to a server for which no
	// snapshot can be taken: it has no hypervisor/cloud target, and the
	// OS-level provider is not configured or found no method on the host
	// (ErrSnapshotUnavailable). true (the default, also when omitted)
	// fails that server before anything is installed; false installs
	// anyway and records why there is no snapshot in ServerRun.SnapshotNote.
	// Any other snapshot error (a provider outage, a broken target) always
	// fails the server. A pointer so that plans saved before this option
	// existed keep the safe behavior.
	SnapshotRequired *bool `json:"snapshot_required,omitempty"`
	// AcceptNoSnapshot lists servers that may be patched although
	// SnapshotRequired is set and nothing could undo the updates. It is set
	// only on a deployment's own copy of the plan, by whoever started it.
	AcceptNoSnapshot []int64             `json:"accept_no_snapshot,omitempty"`
	Install          model.InstallParams `json:"install"`
	// ApplyBaselines makes the install step follow each server's version
	// baselines: exactly the versions they name, nothing else. Holds apply
	// to every plan, with or without this.
	ApplyBaselines bool `json:"apply_baselines,omitempty"`
	// BaselinePins is filled when a deployment starts: per server, the
	// revision of each baseline that reaches it (server id -> baseline id
	// -> revision). Like script versions, a later revision cannot change
	// a run in flight.
	BaselinePins map[int64]map[int64]int `json:"baseline_pins,omitempty"`
	Reboot       RebootMode              `json:"reboot"`
	// RebootWindow, when set, holds reboots until the window is open.
	// Installs still run immediately: this is update/reboot decoupling
	// (install during the day, reboot at night).
	RebootWindow *TimeWindow `json:"reboot_window"`

	// Captures run on each server that will reboot, after its snapshot and
	// before the install, to record state (services, ports) that a later
	// validation script compares with. Nothing is stored by Patchwright: the
	// built-in scripts keep their baseline on the host.
	Captures        []ValidationRef `json:"captures"`
	Validations     []ValidationRef `json:"validations"`
	Checks          []BuiltinCheck  `json:"checks"`
	RevertOnFailure bool            `json:"revert_on_failure"`

	// MaxParallel bounds how many servers are worked on at once, in the
	// install phase and within each reboot wave. 0 means unlimited.
	MaxParallel int `json:"max_parallel"`
	// MaxFailures stops starting new servers once this many have failed.
	// 0 means no limit. Servers never started are marked skipped.
	MaxFailures int `json:"max_failures"`
	// HealthCheckTimeoutSec is how long to wait for a server to answer
	// after its reboot job finished. 0 means DefaultHealthCheckTimeout.
	HealthCheckTimeoutSec int `json:"health_check_timeout_sec"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RequiresSnapshot reports the effective SnapshotRequired (nil = true).
func (p DeploymentPlan) RequiresSnapshot() bool {
	return p.SnapshotRequired == nil || *p.SnapshotRequired
}

// DefaultHealthCheckTimeout applies when a plan leaves the timeout at 0.
const DefaultHealthCheckTimeout = 10 * time.Minute

// HealthCheckTimeout returns the effective post-reboot health check timeout.
func (p DeploymentPlan) HealthCheckTimeout() time.Duration {
	if p.HealthCheckTimeoutSec <= 0 {
		return DefaultHealthCheckTimeout
	}
	return time.Duration(p.HealthCheckTimeoutSec) * time.Second
}

// DeploymentStatus is a run's overall state.
type DeploymentStatus string

const (
	// DeployPending: created (by a user or the scheduler) but not yet
	// claimed by an orchestrator replica.
	DeployPending DeploymentStatus = "pending"
	DeployRunning DeploymentStatus = "running"
	// DeployCancelling: cancel requested; the orchestrator lets in-flight
	// jobs finish, starts nothing new, then moves to cancelled.
	DeployCancelling DeploymentStatus = "cancelling"
	DeploySucceeded  DeploymentStatus = "succeeded"
	// DeployIncomplete: no server failed, but on some of them not every
	// update went in.
	DeployIncomplete DeploymentStatus = "incomplete"
	DeployFailed     DeploymentStatus = "failed"
	DeployCancelled  DeploymentStatus = "cancelled"
)

// Terminal reports whether the run has finished.
func (s DeploymentStatus) Terminal() bool {
	return s == DeploySucceeded || s == DeployIncomplete || s == DeployFailed || s == DeployCancelled
}

// Stage is where one server is in its run.
type Stage string

const (
	StagePending       Stage = "pending"
	StageSnapshot      Stage = "snapshot"
	StageInstall       Stage = "install"
	StageWaitingWindow Stage = "waiting_window" // installed; waiting for its reboot wave / window
	StageReboot        Stage = "reboot"
	StageValidate      Stage = "validate"
	StageRevert        Stage = "revert"
	StageDone          Stage = "done"
	StageFailed        Stage = "failed"
	StageSkipped       Stage = "skipped"
)

// Final reports whether a server has nothing left to do.
func (s Stage) Final() bool { return s == StageDone || s == StageFailed || s == StageSkipped }

// ServerRun is one server's progress inside a Deployment. The job ids are
// what make resuming safe: when a restarted orchestrator finds a stage with
// a job id already recorded, it waits for that job instead of enqueueing a
// second install or reboot.
type ServerRun struct {
	ServerID      int64  `json:"server_id"`
	Stage         Stage  `json:"stage"`
	Wave          int    `json:"wave"` // reboot wave index from the planner
	SnapshotID    *int64 `json:"snapshot_id"`
	InstallJobID  *int64 `json:"install_job_id"`
	ScanJobID     *int64 `json:"scan_job_id"`
	RebootJobID   *int64 `json:"reboot_job_id"`
	CatchUpJobID  *int64 `json:"catchup_job_id"` // install until nothing is left
	Rebooted      bool   `json:"rebooted"`
	Reverted      bool   `json:"reverted"`
	Error         string `json:"error"`          // with stage "done": which updates did not install
	Output        string `json:"output"`         // validation output, truncated
	Captured      bool   `json:"captured"`       // the plan's capture scripts ran
	CaptureOutput string `json:"capture_output"` // their output, truncated
	SnapshotNote  string `json:"snapshot_note"`  // why there is no snapshot (plan snapshot_required=false)
	// UpdatedAt is when the server last changed stage, so "now - UpdatedAt"
	// is the time it has spent in the current stage.
	UpdatedAt time.Time `json:"updated_at"`
	// Progress is the live progress of the job behind the current stage
	// (update 3 of 12, percent). Filled in when the deployment is read, never
	// stored; nil when no job is running for the stage.
	Progress *model.JobProgress `json:"progress,omitempty"`
}

// Deployment is one execution of a plan.
type Deployment struct {
	ID         int64            `json:"id"`
	PlanID     *int64           `json:"plan_id"` // nil if the plan was deleted later
	Plan       DeploymentPlan   `json:"plan"`    // frozen copy taken at start
	Status     DeploymentStatus `json:"status"`
	StartedBy  string           `json:"started_by"`
	ScheduleID *int64           `json:"schedule_id"`
	Waves      [][]int64        `json:"waves"`
	// Prereqs maps a server to the servers that must reach "done" before
	// it may reboot. Frozen at start, like Waves, so editing dependencies
	// mid-run cannot reorder a deployment in flight.
	Prereqs map[int64][]int64 `json:"prereqs"`
	// Clusters are the HA-cluster groups among the targets (cluster.go),
	// frozen at start like Waves.
	Clusters   []ClusterPolicy `json:"clusters"`
	Error      string          `json:"error"`
	Servers    []ServerRun     `json:"servers,omitempty"` // only on GET /deployments/{id}
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at"`
}

// ScriptShell is the interpreter a validation script runs with.
type ScriptShell string

const (
	ShellPOSIX      ScriptShell = "posix"
	ShellPowerShell ScriptShell = "powershell"
)

// ValidationScript is one immutable version of an admin-authored health
// check. Editing a script inserts a new version rather than overwriting,
// so history is auditable and pinned plans keep running the code that was
// reviewed. A script passes when it exits 0.
type ValidationScript struct {
	ID         int64       `json:"id"`
	Name       string      `json:"name"`
	OSFamily   string      `json:"os_family"` // linux | windows | "" (any)
	Shell      ScriptShell `json:"shell"`
	Script     string      `json:"script"`
	TimeoutSec int         `json:"timeout_sec"`
	Version    int         `json:"version"`
	CreatedBy  string      `json:"created_by"`
	CreatedAt  time.Time   `json:"created_at"`
	// Role says which slot the script is meant for (drain, capture,
	// validation, resume); empty for scripts that are not tied to one.
	Role        string `json:"role"`
	Description string `json:"description"`
	// BuiltinKey is set for scripts that ship with Patchwright. They are
	// read-only; copy one to change it.
	BuiltinKey string `json:"builtin_key,omitempty"`
	Builtin    bool   `json:"builtin"`
	// Params are the settings the script declares (computed from Script).
	Params []ParamDef `json:"params"`
	// Versions is filled only on GET /validation-scripts/{id}: every
	// version newest first.
	Versions []ValidationScript `json:"versions,omitempty"`
}

// Schedule starts a plan automatically. Cron uses the standard 5-field
// syntax (robfig/cron/v3), evaluated in TZ (IANA name, default UTC). When a
// MaintenanceWindow is set, cron firings outside it are skipped.
type Schedule struct {
	ID                int64       `json:"id"`
	PlanID            int64       `json:"plan_id"`
	Name              string      `json:"name"`
	Cron              string      `json:"cron"`
	TZ                string      `json:"tz"`
	Enabled           bool        `json:"enabled"`
	MaintenanceWindow *TimeWindow `json:"maintenance_window"`
	// TargetGroupIDs and TargetServerIDs, when either is non-empty, replace
	// the plan's targets for runs this schedule starts.
	TargetGroupIDs   []int64    `json:"target_group_ids"`
	TargetServerIDs  []int64    `json:"target_server_ids"`
	NextRunAt        *time.Time `json:"next_run_at"`
	LastRunAt        *time.Time `json:"last_run_at"`
	LastDeploymentID *int64     `json:"last_deployment_id"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// MarshalJSON adds the settings the script declares, computed from its text.
func (s ValidationScript) MarshalJSON() ([]byte, error) {
	type plain ValidationScript
	s.Params = ParseParams(s.Script)
	if s.Params == nil {
		s.Params = []ParamDef{}
	}
	return json.Marshal(plain(s))
}
