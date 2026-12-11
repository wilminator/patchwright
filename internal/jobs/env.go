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
	t, err := cfg.Dial(ctx, srv, cred, secret, PinHostKey(ctx, e.Store, srv, e.Logf))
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
	details, _ := json.Marshal(map[string]int64{"job_id": e.job.ID, "server_id": e.job.ServerID})
	if err := e.Store.Audit(context.WithoutCancel(ctx), model.AuditEntry{
		Actor: e.job.RequestedBy, Action: "credential.use",
		Target: fmt.Sprintf("credential:%d", id), Details: details,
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
