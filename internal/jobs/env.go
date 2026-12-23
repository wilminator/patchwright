package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// Env is what a Handler gets besides its job: the store, a log writer, and
// a way to reach servers.
type Env struct {
	Store  store.Store
	Output io.Writer // job log shown in the UI; safe for concurrent writes

	runner *Runner
	job    model.Job
	prog   *progressSink // nil in tests that build an Env by hand
}

// progressSink stores a job's live progress. Reports can arrive many times
// a second (apt prints a line per percent), so a change of phase, update
// or item is written at once but a bare percentage change at most once a
// second. PhaseSince moves only when the phase does.
type progressSink struct {
	st  store.Store
	id  int64
	log *slog.Logger
	now func() time.Time

	mu      sync.Mutex
	cur     model.JobProgress
	written model.JobProgress
	wroteAt time.Time
}

func (p *progressSink) report(phase string, current, total int, item string, percent int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	next := model.JobProgress{Phase: phase, Current: current, Total: total, Item: item, PhaseSince: p.cur.PhaseSince, UpdatedAt: now}
	if percent >= 0 {
		next.Percent = &percent
	}
	if phase != p.cur.Phase || p.cur.PhaseSince.IsZero() {
		next.PhaseSince = now
	}
	if next.Total == 0 && phase == p.cur.Phase {
		next.Total = p.cur.Total // a later report may not repeat the total
	}
	p.cur = next
	sameStep := next.Phase == p.written.Phase && next.Current == p.written.Current &&
		next.Total == p.written.Total && next.Item == p.written.Item
	if sameStep && now.Sub(p.wroteAt) < time.Second {
		return
	}
	p.writeLocked()
}

// flush writes the latest report if it has not been written yet.
func (p *progressSink) flush() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cur.Phase != "" && p.cur.UpdatedAt.After(p.written.UpdatedAt) {
		p.writeLocked()
	}
}

func (p *progressSink) writeLocked() {
	// Progress is a nicety: a failed write must never fail the job.
	if err := p.st.SetJobProgress(context.WithoutCancel(context.Background()), p.id, p.cur); err != nil {
		p.log.Warn("jobs: save progress", "job", p.id, "err", err)
		return
	}
	p.written, p.wroteAt = p.cur, p.now()
}

// SetPhase records what the job is doing now, without update counts
// (for example "preparing" or "verifying").
func (e *Env) SetPhase(phase string) {
	if e.prog != nil {
		e.prog.report(phase, 0, 0, "", -1)
	}
}

// ReportProgress records a driver's progress. Pass it to
// osdriver.WithProgress, or use Env.WithProgress.
func (e *Env) ReportProgress(p osdriver.Progress) {
	if e.prog != nil {
		e.prog.report(p.Phase, p.Current, p.Total, p.Item, p.Percent)
	}
}

// WithProgress returns ctx with drivers reporting into this job's progress.
func (e *Env) WithProgress(ctx context.Context) context.Context {
	return osdriver.WithProgress(ctx, e.ReportProgress)
}

// Logf writes one line to the job log.
func (e *Env) Logf(format string, args ...any) {
	fmt.Fprintf(e.Output, format+"\n", args...)
}

// Connect opens a transport to srv for this job.
//
// Credentials are decrypted here, inside the running job, and nowhere else
// (architecture §7.3): the plaintext lives only in this call's memory and
// is handed straight to Dial. Each use is audit logged.
//
// If the server has no pinned SSH host key, the first key seen is pinned
// (TOFU, decisions.md #10); a changed key fails the dial and is recorded
// for an admin to review (docs/maintenance/ssh-host-keys.md). If Dial reports that the server must be reached
// through its agent, the agent tunnel is used instead.
func (e *Env) Connect(ctx context.Context, srv model.Server) (transport.Transport, error) {
	cfg := e.runner.cfg
	if cfg.Dial == nil {
		return nil, fmt.Errorf("jobs: no Dial configured")
	}
	var (
		cred   *model.Credential
		secret model.Secret
	)
	if id := srv.ConnCredentialID(); id != nil { // own credential, or a group's default
		c, s, err := e.openCredential(ctx, *id)
		if err != nil {
			return nil, err
		}
		cred, secret = &c, s
	}
	t, err := cfg.Dial(transport.WithNotice(ctx, e.Logf), srv, cred, secret, PinHostKey(ctx, e.Store, srv, e.Logf))
	if err != nil && cfg.IsAgentErr != nil && cfg.AgentTransport != nil && cfg.IsAgentErr(err) {
		e.Logf("using agent tunnel")
		return cfg.AgentTransport(srv.ID)
	}
	if err != nil {
		NoteHostKeyMismatch(ctx, e.Store, srv, err, e.Logf)
		return nil, fmt.Errorf("connect to %s: %w", srv.Name, err)
	}
	return t, nil
}

// openCredential loads and decrypts a credential. The sealed plaintext is
// the JSON form of model.Secret (the same encoding the API seals).
func (e *Env) openCredential(ctx context.Context, id int64) (model.Credential, model.Secret, error) {
	cfg := e.runner.cfg
	if cfg.Sealer == nil {
		return model.Credential{}, model.Secret{}, fmt.Errorf("jobs: no Sealer configured")
	}
	c, err := e.Store.GetCredential(ctx, id)
	if err != nil {
		return c, model.Secret{}, fmt.Errorf("load credential %d: %w", id, err)
	}
	ct, wk, err := e.Store.GetCredentialSecret(ctx, id)
	if err != nil {
		return c, model.Secret{}, fmt.Errorf("load credential secret %d: %w", id, err)
	}
	plain, err := cfg.Sealer.Open(ctx, ct, wk)
	if err != nil {
		return c, model.Secret{}, fmt.Errorf("decrypt credential %d: %w", id, err)
	}
	var s model.Secret
	err = json.Unmarshal(plain, &s)
	clear(plain) // best effort: drop the plaintext bytes as soon as we can
	if err != nil {
		return c, model.Secret{}, fmt.Errorf("decode credential %d: %w", id, err)
	}
	details := map[string]any{"job_id": e.job.ID, "server_id": e.job.ServerID}
	if c.SSHAuth == model.SSHAuthCert {
		if cfg.CertIssuer == nil {
			return c, s, fmt.Errorf("credential %q signs in with a certificate, but the SSH certificate authority is not available", c.Name)
		}
		key, cert, detail, err := cfg.CertIssuer(ctx, c)
		if err != nil {
			return c, s, fmt.Errorf("issue SSH certificate for %q: %w", c.Name, err)
		}
		s.PrivateKey, s.Certificate = key, cert
		for k, v := range detail {
			details[k] = v
		}
		e.Logf("signed in with a Patchwright SSH certificate (serial %v, valid until %v)", detail["serial"], detail["valid_before"])
	}
	rawDetails, _ := json.Marshal(details)
	if err := e.Store.Audit(context.WithoutCancel(ctx), model.AuditEntry{
		Actor: e.job.RequestedBy, Action: "credential.use",
		Target: fmt.Sprintf("credential:%d", id), Details: rawDetails,
	}); err != nil {
		cfg.Logger.Warn("jobs: audit credential use", "err", err)
	}
	return c, s, nil
}

// Stream wraps t so every command's stdout/stderr is copied into the job
// log as it runs. Scan does not use it (package lists are huge and not
// interesting); install and reboot do, so operators can watch progress.
func (e *Env) Stream(t transport.Transport) transport.Transport {
	return &teeTransport{Transport: t, out: e.Output}
}

type teeTransport struct {
	transport.Transport
	out io.Writer
}

func (t *teeTransport) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	fmt.Fprintf(t.out, "$ %s\n", summarize(cmd.Script))
	cmd.Stdout = tee(cmd.Stdout, t.out)
	cmd.Stderr = tee(cmd.Stderr, t.out)
	return t.Transport.Run(ctx, cmd)
}

func (t *teeTransport) Put(ctx context.Context, dst string, r io.Reader, mode fs.FileMode) error {
	fmt.Fprintf(t.out, "upload %s\n", dst)
	return t.Transport.Put(ctx, dst, r, mode)
}

func tee(existing, out io.Writer) io.Writer {
	if existing == nil {
		return out
	}
	return io.MultiWriter(existing, out)
}

// summarize returns the first non-blank line of a script, truncated, so the
// log shows what ran without dumping whole scripts.
func summarize(script string) string {
	for _, line := range strings.Split(script, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			if len(line) > 120 {
				line = line[:120] + "..."
			}
			return line
		}
	}
	return ""
}

// outputBuffer collects job output in memory and appends it to the store
// at most every interval. Writing every line straight to Postgres would be
// thousands of tiny UPDATEs for a chatty install; a one-second batch keeps
// the UI's live view nearly real time at a fraction of the cost.
type outputBuffer struct {
	ctx context.Context
	st  store.Store
	id  int64
	log *slog.Logger
	mu  sync.Mutex // guards buf and closed
	buf strings.Builder
	// flushMu serializes flushes so chunks reach the store in order even
	// when a size-triggered flush races the timer.
	flushMu sync.Mutex
	done    chan struct{}
	wg      sync.WaitGroup
	closed  bool
}

// flushAt is the size that triggers an immediate flush regardless of timer.
const flushAt = 64 << 10

func newOutputBuffer(ctx context.Context, st store.Store, id int64, every time.Duration, log *slog.Logger) *outputBuffer {
	b := &outputBuffer{ctx: ctx, st: st, id: id, log: log, done: make(chan struct{})}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				b.flush()
			case <-b.done:
				return
			}
		}
	}()
	return b
}

func (b *outputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.buf.Write(p)
	big := b.buf.Len() >= flushAt
	b.mu.Unlock()
	if big {
		b.flush()
	}
	return len(p), nil
}

func (b *outputBuffer) flush() {
	b.flushMu.Lock()
	defer b.flushMu.Unlock()
	b.mu.Lock()
	chunk := b.buf.String()
	b.buf.Reset()
	b.mu.Unlock()
	if chunk == "" {
		return
	}
	if err := b.st.AppendJobOutput(b.ctx, b.id, chunk); err != nil {
		b.log.Warn("jobs: append output", "job", b.id, "err", err)
	}
}

// Close stops the timer and writes whatever is left. Safe to call twice.
func (b *outputBuffer) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	close(b.done)
	b.wg.Wait()
	b.flush()
}
