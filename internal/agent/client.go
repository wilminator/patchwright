package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/version"
)

// Backoff bounds for reconnecting. Exponential backoff keeps a fleet of
// agents from hammering a gateway that is down; jitter keeps them from all
// retrying in the same second when it comes back (the "thundering herd").
const (
	minBackoff = 1 * time.Second
	maxBackoff = 2 * time.Minute
	// A session that lived this long counts as healthy: reset the backoff.
	healthySession = time.Minute
	// How often a long-lived session re-checks certificate expiry.
	renewCheckEvery = 12 * time.Hour
)

// Agent runs the tunnel for one enrolled identity.
type Agent struct {
	Config *Config
	Log    *slog.Logger
	// KeepAlive is the yamux keepalive interval; default 30s.
	KeepAlive time.Duration
	// Elevation controls how Sudo requests are honoured; the zero value
	// picks sudo when not root and nothing when root.
	Elevation Elevation
	// OnUninstall handles the gateway's "uninstall" request (central
	// removal). It must only *schedule* the removal and return quickly:
	// the reply has to reach the server before the service stops. nil
	// means "not supported here" and the gateway gets an error, so the
	// server falls back to SSH/WinRM. The service command sets it to
	// ScheduleSelfUninstall; tests set a recorder.
	OnUninstall func(UninstallRequest) error
}

// Run connects to the gateway and serves requests until ctx is cancelled,
// reconnecting with exponential backoff and jitter after any failure.
func (a *Agent) Run(ctx context.Context) error {
	if a.Log == nil {
		a.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	backoff := minBackoff
	for {
		start := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > healthySession {
			backoff = minBackoff
		}
		// "Equal jitter": sleep somewhere in [backoff/2, backoff].
		sleep := backoff/2 + rand.N(backoff/2+1)
		a.Log.Warn("tunnel down, reconnecting", "err", err, "in", sleep.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(sleep):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// session runs one tunnel connection from dial to disconnect.
func (a *Agent) session(ctx context.Context) error {
	a.maybeRenew(ctx)
	tlsCfg, _, err := a.Config.clientTLS()
	if err != nil {
		return err
	}
	tlsCfg.NextProtos = []string{agentproto.ALPNTunnel}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}, Config: tlsCfg}
	raw, err := d.DialContext(ctx, "tcp", a.Config.Server)
	if err != nil {
		return fmt.Errorf("dial %s: %w", a.Config.Server, err)
	}
	conn := raw.(*tls.Conn)
	if p := conn.ConnectionState().NegotiatedProtocol; p != agentproto.ALPNTunnel {
		conn.Close()
		return fmt.Errorf("gateway did not accept tunnel protocol (ALPN %q)", p)
	}
	hostname, _ := os.Hostname()
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if err := agentproto.WriteJSON(conn, agentproto.Hello{
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version.Version,
	}); err != nil {
		conn.Close()
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	ycfg := yamux.DefaultConfig()
	ycfg.EnableKeepAlive = true
	if a.KeepAlive > 0 {
		ycfg.KeepAliveInterval = a.KeepAlive
	}
	ycfg.LogOutput = io.Discard
	mux, err := yamux.Client(conn, ycfg)
	if err != nil {
		conn.Close()
		return err
	}
	defer mux.Close()
	a.Log.Info("connected to gateway", "server", a.Config.Server, "agent", a.Config.AgentID)

	// Close the session when ctx ends, or when the cert is due for renewal
	// (the next session will renew and present the new cert).
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(renewCheckEvery)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				_ = mux.Close()
				return
			case <-t.C:
				if a.needsRenew() {
					a.Log.Info("certificate due for renewal; reconnecting")
					_ = mux.Close()
					return
				}
			}
		}
	}()

	for {
		st, err := mux.AcceptStream()
		if err != nil {
			if errors.Is(err, yamux.ErrSessionShutdown) {
				return errors.New("session closed")
			}
			return err
		}
		go handleStream(sctx, st, a.Log, a.Elevation, a.OnUninstall)
	}
}

func (a *Agent) needsRenew() bool {
	na, err := a.Config.certNotAfter()
	return err == nil && time.Until(na) < pki.RenewBefore
}

func (a *Agent) maybeRenew(ctx context.Context) {
	if !a.needsRenew() {
		return
	}
	if err := Renew(ctx, a.Config); err != nil {
		// Not fatal: the old cert still works until it expires.
		a.Log.Warn("certificate renewal failed", "err", err)
		return
	}
	a.Log.Info("certificate renewed")
}
