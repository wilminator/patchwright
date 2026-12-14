package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/transport"
)

// Transport returns a transport.Transport that runs commands on agentID
// through its tunnel. It fails fast if the agent is not connected right now.
//
// The returned value does not hold on to a particular tunnel: each Run/Put
// looks up the agent's current session, so if the agent reconnects between
// two steps of a job, the next step simply uses the new connection.
func (g *Gateway) Transport(agentID string) (transport.Transport, error) {
	if _, err := g.session(agentID); err != nil {
		return nil, err
	}
	return &agentTransport{g: g, id: agentID}, nil
}

// Ping round-trips an application-level ping through a new stream. Unlike
// the yamux heartbeat, this proves the agent's request loop is alive.
func (g *Gateway) Ping(ctx context.Context, agentID string) (time.Duration, error) {
	start := time.Now()
	st, stop, err := g.openStream(ctx, agentID)
	if err != nil {
		return 0, err
	}
	defer stop()
	if err := agentproto.WriteJSON(st, agentproto.Header{Op: agentproto.OpPing}); err != nil {
		return 0, ctxErr(ctx, err)
	}
	if _, err := readAck(st); err != nil {
		return 0, ctxErr(ctx, err)
	}
	return time.Since(start), nil
}

// UninstallOptions are passed to the agent with an uninstall request.
type UninstallOptions struct {
	Purge       bool // also delete identity, config and logs
	KeepAccount bool // leave the service account (rights are still removed)
}

// Uninstall asks a connected agent to remove itself. It returns once the
// agent has acknowledged and scheduled the removal; the removal itself
// happens a few seconds later, after which the tunnel closes for good.
// An error means the agent refused or could not do it (an older agent
// without the op, restricted sudo mode, ...): the caller should fall back
// to running the cleanup script over SSH/WinRM.
func (g *Gateway) Uninstall(ctx context.Context, agentID string, o UninstallOptions) error {
	st, stop, err := g.openStream(ctx, agentID)
	if err != nil {
		return err
	}
	defer stop()
	h := agentproto.Header{Op: agentproto.OpUninstall, Purge: o.Purge, KeepAccount: o.KeepAccount}
	if err := agentproto.WriteJSON(st, h); err != nil {
		return ctxErr(ctx, err)
	}
	if _, err := readAck(st); err != nil {
		return ctxErr(ctx, fmt.Errorf("gateway: uninstall on %s: %w", agentID, err))
	}
	return nil
}

// UpdateOptions describe the agent binary UpdateAgent pushes.
type UpdateOptions struct {
	Version string    // as `patchwright-agent version` prints it
	SHA256  string    // lowercase hex
	Size    int64     // exact number of bytes Binary yields
	Binary  io.Reader // the new executable
	// Signature is the Sigstore bundle (JSON) for Binary.
	Signature string
}

// ErrUpdateUnsupported means the agent is too old to know the update op.
var ErrUpdateUnsupported = errors.New("agent does not support self-update")

// updateAckTimeout bounds how long we wait for the agent's answer after the
// last byte: it hashes and smoke-tests the binary and starts the updater.
const updateAckTimeout = 2 * time.Minute

// UpdateAgent pushes a new agent executable to a connected agent (op
// update). It returns once the agent has verified the bytes (SHA-256 and a
// run of `version`) and scheduled the swap; the swap and the restart on the
// new binary happen a few seconds later, after which the agent reconnects
// with its new version, or, if it cannot, rolls back. An error means the
// agent did NOT start an update and keeps running as before.
func (g *Gateway) UpdateAgent(ctx context.Context, agentID string, o UpdateOptions) error {
	if o.Size <= 0 || o.Size > agentproto.MaxUpdateSize {
		return fmt.Errorf("gateway: update size %d out of range", o.Size)
	}
	st, stop, err := g.openStream(ctx, agentID)
	if err != nil {
		return err
	}
	defer stop()
	h := agentproto.Header{Op: agentproto.OpUpdate, Version: o.Version, SHA256: o.SHA256, Size: o.Size, Signature: o.Signature}
	if err := agentproto.WriteJSON(st, h); err != nil {
		return ctxErr(ctx, err)
	}
	_, copyErr := io.CopyN(st, o.Binary, o.Size)
	if t, ok := any(st).(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = t.SetReadDeadline(time.Now().Add(updateAckTimeout))
	}
	_, ackErr := readAck(st)
	if ackErr != nil {
		if strings.HasPrefix(ackErr.Error(), "unknown op") {
			return ErrUpdateUnsupported
		}
		return ctxErr(ctx, fmt.Errorf("gateway: update %s: %w", agentID, ackErr))
	}
	if copyErr != nil {
		return ctxErr(ctx, copyErr)
	}
	g.log.Info("agent update started", "agent", agentID, "version", o.Version)
	return nil
}

type agentTransport struct {
	g  *Gateway
	id string
}

func (t *agentTransport) Kind() transport.Kind { return transport.Agent }

// Close is a no-op: the tunnel belongs to the gateway, not to one job.
func (t *agentTransport) Close() error { return nil }

// openStream opens a yamux stream to the agent and arranges for it to be
// torn down when ctx ends. The returned stop func must be called; it closes
// the stream.
//
// Cancellation works by closing the stream: the agent watches for EOF on
// the stream while a command runs and kills the process when it sees it.
// We also set a read deadline so our own blocked Read returns immediately
// rather than waiting for the agent to acknowledge.
func (g *Gateway) openStream(ctx context.Context, agentID string) (*yamux.Stream, func(), error) {
	s, err := g.session(agentID)
	if err != nil {
		return nil, nil, err
	}
	st, err := s.mux.OpenStream()
	if err != nil {
		return nil, nil, fmt.Errorf("gateway: open stream to %s: %w", agentID, err)
	}
	cancel := context.AfterFunc(ctx, func() {
		_ = st.SetDeadline(time.Now())
		_ = st.Close()
	})
	return st, func() { cancel(); _ = st.Close() }, nil
}

// Run implements transport.Transport. Sudo is passed to the agent, which
// elevates with `sudo -n` when it runs as its unprivileged service account
// and ignores the flag when it already runs as root (or on Windows, where
// the service account is an administrator).
func (t *agentTransport) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	var res transport.Result
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	shell := string(cmd.Shell)
	if shell == "" {
		shell = agentproto.ShellPOSIX
	}
	h := agentproto.Header{Op: agentproto.OpRun, Shell: shell, Script: cmd.Script, Sudo: cmd.Sudo}
	// Tell the agent about the deadline too, so a command is killed on the
	// host even if the tunnel drops mid-run and our cancellation never arrives.
	if dl, ok := ctx.Deadline(); ok {
		h.TimeoutMS = max(time.Until(dl).Milliseconds(), 1)
	}
	st, stop, err := t.g.openStream(ctx, t.id)
	if err != nil {
		return res, err
	}
	defer stop()
	if err := agentproto.WriteJSON(st, h); err != nil {
		return res, ctxErr(ctx, err)
	}
	var stdout, stderr bytes.Buffer
	for {
		ft, p, err := agentproto.ReadFrame(st)
		if err != nil {
			res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
			return res, ctxErr(ctx, fmt.Errorf("gateway: run on %s: %w", t.id, err))
		}
		switch ft {
		case agentproto.FrameStdout:
			stdout.Write(p)
			if cmd.Stdout != nil {
				_, _ = cmd.Stdout.Write(p)
			}
		case agentproto.FrameStderr:
			stderr.Write(p)
			if cmd.Stderr != nil {
				_, _ = cmd.Stderr.Write(p)
			}
		case agentproto.FrameExit:
			res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
			res.ExitCode, err = agentproto.ExitCode(p)
			return res, err
		case agentproto.FrameError:
			res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
			if agentproto.IsTimeout(p) {
				// The agent's copy of our deadline fired before ours did.
				// Report it the same way so callers can rely on
				// errors.Is(err, context.DeadlineExceeded).
				return res, fmt.Errorf("gateway: agent %s: %s: %w", t.id, p, context.DeadlineExceeded)
			}
			return res, fmt.Errorf("gateway: agent %s: %s", t.id, p)
		default:
			return res, fmt.Errorf("gateway: unexpected frame %v", ft)
		}
	}
}

// Put implements transport.Transport. The protocol needs the size up front
// (so the agent knows where the file ends without a second framing layer);
// if r cannot tell us its size we spool it to a temp file first.
func (t *agentTransport) Put(ctx context.Context, dst string, r io.Reader, mode fs.FileMode) error {
	size, body, cleanup, err := sized(r)
	if err != nil {
		return err
	}
	defer cleanup()
	st, stop, err := t.g.openStream(ctx, t.id)
	if err != nil {
		return err
	}
	defer stop()
	h := agentproto.Header{Op: agentproto.OpPut, Dst: dst, Mode: uint32(mode.Perm()), Size: size}
	if err := agentproto.WriteJSON(st, h); err != nil {
		return ctxErr(ctx, err)
	}
	_, copyErr := io.CopyN(st, body, size)
	// Read the agent's verdict even if our copy failed: the agent drains the
	// body and replies with a precise error ("permission denied") which is
	// more useful than our "broken pipe".
	_, ackErr := readAck(st)
	if ackErr != nil {
		return ctxErr(ctx, fmt.Errorf("gateway: put %s on %s: %w", dst, t.id, ackErr))
	}
	if copyErr != nil {
		return ctxErr(ctx, copyErr)
	}
	return nil
}

// readAck reads the single exit/error frame that ends put and ping.
func readAck(r io.Reader) (int, error) {
	ft, p, err := agentproto.ReadFrame(r)
	if err != nil {
		return 0, err
	}
	switch ft {
	case agentproto.FrameExit:
		code, err := agentproto.ExitCode(p)
		if err == nil && code != 0 {
			err = fmt.Errorf("agent returned code %d", code)
		}
		return code, err
	case agentproto.FrameError:
		return 0, errors.New(string(p))
	}
	return 0, fmt.Errorf("unexpected frame %v", ft)
}

// sized returns the number of bytes remaining in r, spooling to a temp file
// when r is an arbitrary stream.
func sized(r io.Reader) (int64, io.Reader, func(), error) {
	noop := func() {}
	switch v := r.(type) {
	case interface{ Len() int }: // bytes.Reader, strings.Reader, bytes.Buffer
		return int64(v.Len()), r, noop, nil
	case *os.File:
		if st, err := v.Stat(); err == nil && st.Mode().IsRegular() {
			if off, err := v.Seek(0, io.SeekCurrent); err == nil {
				return st.Size() - off, r, noop, nil
			}
		}
	}
	f, err := os.CreateTemp("", "patchwright-put-*")
	if err != nil {
		return 0, nil, noop, err
	}
	cleanup := func() { f.Close(); os.Remove(f.Name()) }
	n, err := io.Copy(f, r)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		cleanup()
		return 0, nil, noop, err
	}
	return n, f, cleanup, nil
}

// ctxErr prefers the context's error (timeout/cancel) over the I/O error it
// caused, so callers can test errors.Is(err, context.DeadlineExceeded).
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	return err
}
