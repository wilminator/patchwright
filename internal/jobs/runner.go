// Package jobs runs Patchwright's background work (scan, install, reboot,
// and any job kind another package registers) on top of River, a
// Postgres-backed queue (docs/architecture.md §2.1, docs/decisions.md #5).
//
// Two tables cooperate:
//
//   - Our own jobs table (via store.Store) is the record of truth that the API
//     and UI read: status, params, result, output.
//   - River's river_job table only schedules work. Every River job has the
//     single kind "patchwright_job" and its args carry nothing but our job
//     id. Keeping River's args tiny means the River schema never needs to
//     know about our job kinds, and we can add kinds without touching River.
//
// The Runner dispatches each River job to a Handler registered for the
// job's model.JobKind, so other packages (catalog, deployments, agent
// deployment) plug in their own kinds with Register.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/vault"
)

// RiverKind is the one River job kind Patchwright uses.
const RiverKind = "patchwright_job"

// riverArgs is the payload River stores. Only our job id: everything else
// lives in our own jobs table so there is one source of truth.
type riverArgs struct {
	JobID int64 `json:"job_id"`
}

func (riverArgs) Kind() string { return RiverKind }

// DialFunc opens a transport to a server. It is injected (rather than
// imported from the connect package) so jobs can be tested with fakes and
// so the transport layer stays independent of the queue.
//
// cred is nil when the server has no credential (e.g. agent-only servers).
// onNewHostKey is called when SSH sees a host key and the server has no
// pinned fingerprint yet (trust on first use, decisions.md #10); returning
// an error aborts the connection.
type DialFunc func(ctx context.Context, srv model.Server, cred *model.Credential, secret model.Secret, onNewHostKey func(fp, ip string) error) (transport.Transport, error)

// DetectFunc identifies the OS behind a transport (osdriver's DetectLinux /
// DetectWindows, combined by the caller).
type DetectFunc func(ctx context.Context, t transport.Transport) (osdriver.OSInfo, error)

// CertIssuer makes the key pair and signed certificate for one connection
// of an ssh_cert credential (sshca.Service.IssueFor).
type CertIssuer func(ctx context.Context, cred model.Credential) (privateKey, certificate string, detail map[string]any, err error)

// Config holds the Runner's dependencies and tuning knobs.
type Config struct {
	Pool   *pgxpool.Pool // River's queue lives in this database
	Store  store.Store
	Sealer vault.Sealer // decrypts credentials, only inside a running job
	// CertIssuer signs a one-time SSH certificate for an ssh_cert
	// credential. detail goes in the audit entry (serial, principals, CA).
	CertIssuer CertIssuer
	Dial       DialFunc
	Detect     DetectFunc

	// AgentTransport returns the live agent tunnel for a server. It is used
	// only when Dial fails with an error for which IsAgentErr returns true
	// (for example "this server is reached through its agent"). Both are
	// optional; without them agent fallback is off.
	AgentTransport func(serverID int64) (transport.Transport, error)
	IsAgentErr     func(error) bool

	// Workers is how many jobs this process runs at once. Zero makes an
	// insert-only Runner: the API server role enqueues and cancels but
	// never executes jobs, which is what you want when workers scale
	// separately (architecture §2).
	Workers int

	// RebootTimeout bounds how long a reboot job waits for the server to
	// come back. Default 15 minutes.
	RebootTimeout time.Duration
	// RebootTimeoutWindows is the same for Windows servers, which can spend
	// 45 minutes applying updates during a restart. Default 60 minutes, or
	// RebootTimeout when only that one is set.
	RebootTimeoutWindows time.Duration
	// RebootInitialWait is how long to wait after issuing the reboot before
	// the first reconnect attempt. Default 20 seconds.
	RebootInitialWait time.Duration
	// RebootPollMin is the first delay between reconnect attempts; it
	// doubles each attempt up to RebootPollMax. Default 5 seconds.
	RebootPollMin time.Duration
	// RebootPollMax caps the backoff between reconnect attempts. Default 1 minute.
	RebootPollMax time.Duration

	// OutputFlush is how often buffered job output is written to the store.
	// Default 1 second: live enough for a UI tail, cheap on the database.
	OutputFlush time.Duration

	// StuckAfter tells River when a running job is presumed dead (its worker
	// crashed). It must exceed the longest real job, since Windows installs
	// can take hours. Default 12 hours.
	StuckAfter time.Duration

	Logger *slog.Logger

	// DisableDiagnostics stops the runner from reading event logs from a
	// server whose job failed (used by tests that count server commands).
	DisableDiagnostics bool
	// CaptureEnabled is asked at each failure whether to read logs from
	// the server (the "error bundles" setting). Nil means always.
	CaptureEnabled func(ctx context.Context) bool

	// Callbacks and AgentBoot are optional "server is back" signals that cut
	// the reboot wait short (see callback.go). Without them reboots poll.
	Callbacks RebootCallbacks
	AgentBoot AgentBootFunc

	// WindowsUpdate is optional. It picks the update source (device
	// configuration, Microsoft Update, Windows Update) for each Windows
	// job and records the configuration each scan detected. Without it
	// every Windows server uses its own configuration.
	WindowsUpdate WindowsUpdatePolicy
}

// WindowsUpdatePolicy is implemented by internal/winupdate.
type WindowsUpdatePolicy interface {
	// EffectiveSource returns the source to use for srv and why.
	EffectiveSource(ctx context.Context, srv model.Server) (model.UpdateSource, string, error)
	// RecordDetected saves the device configuration a scan found.
	RecordDetected(ctx context.Context, serverID int64, src osdriver.WindowsUpdateSource) error
}

func (c *Config) defaults() {
	if c.RebootTimeoutWindows == 0 {
		c.RebootTimeoutWindows = c.RebootTimeout
	}
	if c.RebootTimeoutWindows == 0 {
		c.RebootTimeoutWindows = 60 * time.Minute
	}
	if c.RebootTimeout == 0 {
		c.RebootTimeout = 15 * time.Minute
	}
	if c.RebootInitialWait == 0 {
		c.RebootInitialWait = 20 * time.Second
	}
	if c.RebootPollMin == 0 {
		c.RebootPollMin = 5 * time.Second
	}
	if c.RebootPollMax == 0 {
		c.RebootPollMax = time.Minute
	}
	if c.OutputFlush == 0 {
		c.OutputFlush = time.Second
	}
	if c.StuckAfter == 0 {
		c.StuckAfter = 12 * time.Hour
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Handler runs one job kind. It returns a result that is stored as JSON on
// the job (nil is fine). Returning an error fails the job; if ctx was
// cancelled the job is recorded as cancelled instead.
//
// Handlers write human-readable progress to env.Output and reach servers
// with env.Connect, which handles credentials, TOFU and agent fallback.
type Handler func(ctx context.Context, job model.Job, env *Env) (result any, err error)

// Runner enqueues, executes and cancels jobs.
type Runner struct {
	cfg    Config
	client *river.Client[pgx.Tx] // nil in unit tests that call execute directly

	mu       sync.RWMutex
	handlers map[model.JobKind]Handler
	cache    PatchCache
	locks    NativeLocks
}

// New builds a Runner with the built-in scan, install and reboot handlers
// registered. Call Start to begin working jobs (only if cfg.Workers > 0).
func New(cfg Config) (*Runner, error) {
	if cfg.Store == nil {
		return nil, errors.New("jobs: Store is required")
	}
	if cfg.Pool == nil {
		return nil, errors.New("jobs: Pool is required")
	}
	cfg.defaults()
	r := newRunner(cfg)

	rc := &river.Config{
		// -1: never time a job out. Installs and reboots legitimately run long;
		// cancellation is explicit (Cancel) instead.
		JobTimeout:           -1,
		RescueStuckJobsAfter: cfg.StuckAfter,
		Logger:               cfg.Logger,
	}
	if cfg.Workers > 0 {
		workers := river.NewWorkers()
		river.AddWorker(workers, &riverWorker{r: r})
		rc.Workers = workers
		rc.Queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: cfg.Workers}}
	}
	client, err := river.NewClient(riverpgxv5.New(cfg.Pool), rc)
	if err != nil {
		return nil, fmt.Errorf("jobs: river client: %w", err)
	}
	r.client = client
	return r, nil
}

// newRunner sets up the handler registry without River, so unit tests can
// drive execute directly.
func newRunner(cfg Config) *Runner {
	cfg.defaults()
	r := &Runner{cfg: cfg, handlers: map[model.JobKind]Handler{}}
	r.Register(model.JobScan, scanHandler)
	r.Register(model.JobInstall, installHandler)
	r.Register(model.JobReboot, r.rebootHandler)
	r.Register(model.JobStage, stageHandler(r))
	r.Register(model.JobLock, lockHandler(r))
	return r
}

// RunMigrations creates or upgrades River's tables. Our own tables are
// migrated by the store package; River ships its own migrations so we
// let it manage them.
func RunMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	m, err := rivermigrate.New(riverpgxv5.New(pool), nil)
	if err != nil {
		return fmt.Errorf("jobs: river migrator: %w", err)
	}
	if _, err := m.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("jobs: river migrate: %w", err)
	}
	return nil
}

// Register installs the handler for a job kind, replacing any existing
// one. Safe to call before or after Start: the registry is consulted each
// time a job runs, not when River is configured.
func (r *Runner) Register(kind model.JobKind, h Handler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handlers[kind] = h
}

func (r *Runner) handler(kind model.JobKind) (Handler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.handlers[kind]
	return h, ok
}

// Start begins fetching and working jobs. It is a no-op for an insert-only
// Runner (Workers == 0).
func (r *Runner) Start(ctx context.Context) error {
	if r.cfg.Workers == 0 {
		return nil
	}
	return r.client.Start(ctx)
}

// Stop waits for running jobs to finish (or ctx to expire).
func (r *Runner) Stop(ctx context.Context) error {
	if r.cfg.Workers == 0 {
		return nil
	}
	return r.client.Stop(ctx)
}

// Enqueue records the job in our table (store.CreateJob, which enforces
// "one mutating job per server" with ErrConflict) and then schedules it in
// River.
//
// The two writes are not in one transaction because store.Store does not
// expose transactions. If the River insert fails, we mark our row failed
// so it never sits "queued" forever with nothing to run it; the caller
// still gets the error.
func (r *Runner) Enqueue(ctx context.Context, j model.Job) (model.Job, error) {
	j.Status = model.JobQueued
	if len(j.Params) == 0 {
		j.Params = json.RawMessage("{}")
	}
	created, err := r.cfg.Store.CreateJob(ctx, j)
	if err != nil {
		return model.Job{}, err
	}
	// MaxAttempts 1: River must never retry on its own. Re-running an
	// install or reboot behind the operator's back is worse than failing.
	_, err = r.client.Insert(ctx, riverArgs{JobID: created.ID}, &river.InsertOpts{MaxAttempts: 1})
	if err != nil {
		msg := "enqueue failed: " + err.Error()
		if ferr := r.cfg.Store.FinishJob(context.WithoutCancel(ctx), created.ID, model.JobFailed, nil, msg); ferr != nil {
			r.cfg.Logger.Error("jobs: mark failed after enqueue error", "job", created.ID, "err", ferr)
		}
		return model.Job{}, fmt.Errorf("jobs: enqueue: %w", err)
	}
	return created, nil
}

// Cancel stops a queued or running job and returns its updated row.
// Finished jobs return store.ErrConflict.
//
// River's JobCancel works across processes: a queued job is never picked
// up, and a running job's context is cancelled on whichever worker holds
// it (River signals it through Postgres LISTEN/NOTIFY). The worker then
// records "cancelled" itself; for a still-queued job no worker will ever
// run, so we record it here.
func (r *Runner) Cancel(ctx context.Context, id int64) (model.Job, error) {
	j, err := r.cfg.Store.GetJob(ctx, id)
	if err != nil {
		return model.Job{}, err
	}
	if j.Status != model.JobQueued && j.Status != model.JobRunning {
		return model.Job{}, fmt.Errorf("job %d is already %s: %w", id, j.Status, store.ErrConflict)
	}
	riverID, err := r.riverJobID(ctx, id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return model.Job{}, err
	}
	if err == nil {
		if _, err := r.client.JobCancel(ctx, riverID); err != nil && !errors.Is(err, river.ErrNotFound) {
			return model.Job{}, fmt.Errorf("jobs: river cancel: %w", err)
		}
	}
	if j.Status == model.JobQueued {
		if err := r.cfg.Store.FinishJob(ctx, id, model.JobCancelled, nil, "cancelled before it started"); err != nil {
			return model.Job{}, err
		}
	}
	return r.cfg.Store.GetJob(ctx, id)
}

// riverJobID finds River's row for our job id. We look it up instead of
// storing it so the store contract does not need a River-specific column.
func (r *Runner) riverJobID(ctx context.Context, jobID int64) (int64, error) {
	var id int64
	err := r.cfg.Pool.QueryRow(ctx,
		`SELECT id FROM river_job WHERE kind = $1 AND (args->>'job_id')::bigint = $2 ORDER BY id DESC LIMIT 1`,
		RiverKind, jobID).Scan(&id)
	return id, err
}

// riverWorker adapts River's typed worker interface to our dispatcher.
type riverWorker struct {
	river.WorkerDefaults[riverArgs]
	r *Runner
}

func (w *riverWorker) Work(ctx context.Context, job *river.Job[riverArgs]) error {
	return w.r.execute(ctx, job.Args.JobID)
}

// execute runs one of our jobs from start to finish and records the
// outcome. It returns an error to River only when the store itself is
// unreachable; handler failures are recorded on our row and are a
// "successful" River run, so River does not retry them.
func (r *Runner) execute(ctx context.Context, id int64) (retErr error) {
	st := r.cfg.Store
	// Store writes about the job's fate must happen even if ctx was
	// cancelled, otherwise a cancelled job would stay "running".
	bg := context.WithoutCancel(ctx)

	job, err := st.GetJob(bg, id)
	if err != nil {
		return fmt.Errorf("jobs: load job %d: %w", id, err)
	}
	if job.Status != model.JobQueued {
		// Cancelled while queued, or a duplicate delivery: nothing to do.
		return nil
	}
	h, ok := r.handler(job.Kind)
	if !ok {
		return st.FinishJob(bg, id, model.JobFailed, nil, fmt.Sprintf("no handler for job kind %q", job.Kind))
	}
	if err := st.MarkJobRunning(bg, id); err != nil {
		return fmt.Errorf("jobs: mark running: %w", err)
	}

	out := newOutputBuffer(bg, st, id, r.cfg.OutputFlush, r.cfg.Logger)
	prog := &progressSink{st: st, id: id, log: r.cfg.Logger, now: time.Now}
	env := &Env{Store: st, Output: out, runner: r, job: job, prog: prog}

	// A panicking handler must not leave the row "running" forever.
	defer func() {
		if p := recover(); p != nil {
			out.Close()
			retErr = st.FinishJob(bg, id, model.JobFailed, nil, fmt.Sprintf("internal error: %v", p))
			r.cfg.Logger.Error("jobs: handler panic", "job", id, "kind", job.Kind, "panic", p)
		}
	}()

	result, herr := h(ctx, job, env)
	out.Close()
	prog.flush()

	var resJSON []byte
	if result != nil {
		if resJSON, err = json.Marshal(result); err != nil {
			herr = errors.Join(herr, fmt.Errorf("encode result: %w", err))
			resJSON = nil
		}
	}
	switch {
	case ctx.Err() != nil:
		return st.FinishJob(bg, id, model.JobCancelled, resJSON, "cancelled")
	case errors.As(herr, new(*incompleteError)):
		err := st.FinishJob(bg, id, model.JobIncomplete, resJSON, herr.Error())
		r.diagnoseAsync(id)
		return err
	case herr != nil:
		err := st.FinishJob(bg, id, model.JobFailed, resJSON, herr.Error())
		r.diagnoseAsync(id)
		return err
	default:
		return st.FinishJob(bg, id, model.JobSucceeded, resJSON, "")
	}
}

// diagnoseAsync captures server logs for a job that just failed without
// holding up the worker (the server may be slow or unreachable).
func (r *Runner) diagnoseAsync(id int64) {
	if r.cfg.DisableDiagnostics {
		return
	}
	if f := r.cfg.CaptureEnabled; f != nil && !f(context.Background()) {
		return
	}
	go func() {
		if err := r.Diagnose(context.Background(), id); err != nil {
			r.cfg.Logger.Warn("jobs: capture diagnostics", "job", id, "err", err)
		}
	}()
}
