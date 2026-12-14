package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/wilminator/patchwright/internal/agentproto"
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
	// Config is the identity and settings loaded from agent.json. Run may
	// update Servers/LastGood in it (and on disk); read those through
	// a.snapshot(), never directly, while Run is going.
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
	// OnUpdate handles the gateway's "update" request: it must verify the
	// bytes read from the reader, stage them and *schedule* the swap, then
	// return (see StageUpdate, ScheduleUpdate). nil means "not supported
	// here": the agent does not advertise the feature and answers the op
	// with an error. The service command sets it; tests set a recorder.
	OnUpdate func(UpdateRequest, io.Reader) error
	// Resolver looks up the SRV records of "srv:<domain>" entries in
	// Config.Servers; nil means net.DefaultResolver.
	Resolver Resolver

	// mu guards Config.Servers and Config.LastGood, which the set_servers
	// handler (a stream goroutine) and the reconnect loop both touch.
	mu sync.Mutex
	// disc expands and caches srv entries; set up by Run.
	disc *discovery
}

// addrState is the reconnect bookkeeping for one gateway address. Each
// address backs off on its own, so a dead fallback does not slow down
// reconnecting to a primary that just restarted, and vice versa.
type addrState struct {
	backoff time.Duration // next wait after a failure
	next    time.Time     // not before this
}

// Run connects to the gateway and serves requests until ctx is cancelled.
//
// With several addresses (Config.Servers) it works like this:
//
//   - Addresses are tried in preference order: the last one that worked,
//     then the configured order (primary first). A "srv:<domain>" entry
//     is replaced in place by the targets of its DNS SRV records (see
//     discovery.expand), looked up again every few minutes.
//   - An address that fails waits before it is tried again, with
//     exponential backoff and jitter per address (per resolved host:port
//     for srv targets). Meanwhile the next address in line is tried at
//     once, which is what makes failover fast.
//   - When every target of an srv entry has failed, its records are
//     looked up again on the next pass: they may have moved.
//   - When every address is waiting, Run sleeps until the first is ready.
//
// The only error it returns is ErrReenrollRequired (wrapped): the gateway
// has said this identity is finished, so retrying would loop forever.
func (a *Agent) Run(ctx context.Context) error {
	if a.Log == nil {
		a.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	a.disc = newDiscovery(a.Resolver, a.Log)
	states := map[string]*addrState{}
	for {
		cands := a.candidates(ctx)
		c, wait := pick(cands, states, time.Now())
		if len(cands) == 0 {
			// Only srv entries, and none has resolved yet: wait for the
			// next lookup.
			wait = max(time.Until(a.disc.nextLookup()), minBackoff)
			a.Log.Warn("no gateway address available: DNS discovery has not found any gateway yet", "retry_in", wait.Round(time.Millisecond))
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			continue
		}
		start := time.Now()
		connected, err := a.session(ctx, c)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrReenrollRequired) {
			a.Log.Error("agent stopped: re-enrollment required", "err", err)
			return err
		}
		st := states[c.addr]
		if connected && time.Since(start) > healthySession {
			st.backoff = minBackoff
		}
		// "Equal jitter": wait somewhere in [backoff/2, backoff].
		sleep := st.backoff/2 + rand.N(st.backoff/2+1)
		st.next = time.Now().Add(sleep)
		st.backoff = min(st.backoff*2, maxBackoff)
		if connected {
			a.Log.Warn("tunnel down, reconnecting", "server", c.addr, "via", c.via, "err", err)
		} else {
			a.Log.Warn("cannot reach gateway", "server", c.addr, "via", c.via, "err", err, "retry_in", sleep.Round(time.Millisecond))
		}
		if c.via != "" && allWaiting(cands, c.via, states, time.Now()) {
			a.disc.refreshSoon(c.via)
		}
	}
}

// candidates returns the addresses to try, in preference order, with srv
// entries expanded.
func (a *Agent) candidates(ctx context.Context) []candidate {
	cfg := a.snapshot()
	a.disc.forget(cfg.Servers)
	return a.disc.expand(ctx, cfg.Servers, cfg.LastGood, cfg.LastGoodVia)
}

// allWaiting reports whether every candidate found through via is
// backing off after a failure.
func allWaiting(cands []candidate, via string, states map[string]*addrState, now time.Time) bool {
	for _, c := range cands {
		if c.via != via {
			continue
		}
		if st := states[c.addr]; st == nil || !st.next.After(now) {
			return false
		}
	}
	return true
}

// pick chooses the next address to dial: the first in preference order
// whose backoff has passed. If none is ready it returns how long to wait.
func pick(cands []candidate, states map[string]*addrState, now time.Time) (candidate, time.Duration) {
	// Forget addresses that set_servers or DNS removed.
	for k := range states {
		if !slices.ContainsFunc(cands, func(c candidate) bool { return c.addr == k }) {
			delete(states, k)
		}
	}
	var soonest time.Time
	for _, c := range cands {
		st := states[c.addr]
		if st == nil {
			st = &addrState{backoff: minBackoff}
			states[c.addr] = st
		}
		if !st.next.After(now) {
			return c, 0
		}
		if soonest.IsZero() || st.next.Before(soonest) {
			soonest = st.next
		}
	}
	if soonest.IsZero() {
		return candidate{}, 0
	}
	return candidate{}, soonest.Sub(now)
}

// snapshot returns a copy of the config that is safe to read without
// holding a.mu.
func (a *Agent) snapshot() Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := *a.Config
	c.Servers = slices.Clone(a.Config.Servers)
	return c
}

// updateConfig applies fn to a copy of the config, saves it, and only then
// makes it current: if the disk write fails, memory and disk still agree.
func (a *Agent) updateConfig(fn func(c *Config)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := *a.Config
	c.Servers = slices.Clone(a.Config.Servers)
	fn(&c)
	if err := c.Save(); err != nil {
		return err
	}
	// Copy back only the fields this can change: other code (and tests)
	// read AgentID, Dir etc. without the lock, which is fine because
	// those never change after enrollment.
	a.Config.Servers, a.Config.Server, a.Config.LastGood, a.Config.LastGoodVia = c.Servers, c.Server, c.LastGood, c.LastGoodVia
	return nil
}

// SetServers validates and saves a new list of gateway addresses. It is
// the handler for the gateway's set_servers request. The live tunnel is
// left alone (it works, and the gateway is waiting for our answer on it);
// the new list takes effect at the next reconnect.
func (a *Agent) SetServers(servers []string) error {
	if err := agentproto.ValidateServers(servers); err != nil {
		return err
	}
	err := a.updateConfig(func(c *Config) {
		c.Servers = slices.Clone(servers)
		// Keep LastGood only if it is still in the list (directly, or
		// through the srv entry it was discovered by), so the agent
		// reconnects through an address it knows works.
		if !slices.Contains(servers, c.LastGoodVia) {
			c.LastGoodVia = ""
		}
		if c.LastGoodVia == "" && !slices.Contains(servers, c.LastGood) {
			c.LastGood = ""
		}
	})
	if err != nil {
		return fmt.Errorf("save %s: %w", ConfigFile, err)
	}
	a.Log.Info("gateway addresses updated by the server; used from the next reconnect", "servers", servers)
	return nil
}

// session runs one tunnel connection to c.addr from dial to disconnect.
// connected reports whether the tunnel came up at all (for the logs and
// the backoff).
//
// For an address found through DNS discovery, c.addr is the SRV target
// (host:port), so the TLS SNI is the target's name, not the srv domain.
func (a *Agent) session(ctx context.Context, c candidate) (connected bool, err error) {
	addr := c.addr
	if err := a.maybeRenew(ctx); errors.Is(err, ErrReenrollRequired) {
		return false, err
	}
	cfg := a.snapshot()
	tlsCfg, _, err := cfg.clientTLS(addr)
	if err != nil {
		return false, err
	}
	tlsCfg.NextProtos = []string{agentproto.ALPNTunnel}
	conn, err := dialTLS(ctx, cfg.Proxy, addr, tlsCfg)
	if err != nil {
		return false, fmt.Errorf("dial %s: %w", addr, err)
	}
	if p := conn.ConnectionState().NegotiatedProtocol; p != agentproto.ALPNTunnel {
		conn.Close()
		return false, fmt.Errorf("gateway did not accept tunnel protocol (ALPN %q)", p)
	}
	hostname, _ := os.Hostname()
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if err := agentproto.WriteJSON(conn, agentproto.Hello{
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: version.Version,
		Servers: cfg.Servers, BootTime: bootTime(), RebootNeeded: rebootNeeded(),
		Features: a.features(), Update: ReadUpdateReport(cfg.Dir),
	}); err != nil {
		conn.Close()
		return false, err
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
		return false, err
	}
	defer mux.Close()
	a.Log.Info("connected to gateway", "server", addr, "via", c.via, "agent", cfg.AgentID)
	if cfg.LastGood != addr || cfg.LastGoodVia != c.via {
		if err := a.updateConfig(func(cf *Config) { cf.LastGood, cf.LastGoodVia = addr, c.via }); err != nil {
			a.Log.Warn("could not record the last good gateway address", "err", err)
		}
	}

	// If this process is the product of a self-update, tell the updater we
	// made it: the tunnel is up, so the gateway accepts this version.
	if err := confirmUpdate(cfg.Dir); err != nil {
		a.Log.Warn("could not record the update confirmation", "err", err)
	}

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

	h := streamHandlers{elev: a.Elevation, onUninstall: a.OnUninstall, onSetServers: a.SetServers, onUpdate: a.OnUpdate}
	for {
		st, err := mux.AcceptStream()
		if err != nil {
			if errors.Is(err, yamux.ErrSessionShutdown) {
				return true, errors.New("session closed")
			}
			return true, err
		}
		go handleStream(sctx, st, a.Log, h)
	}
}

// features lists the optional ops this agent process handles.
func (a *Agent) features() []string {
	if a.OnUpdate != nil {
		return []string{agentproto.FeatureUpdate}
	}
	return nil
}

func (a *Agent) needsRenew() bool {
	cfg := a.snapshot()
	cert, err := cfg.cert()
	return err == nil && time.Until(cert.NotAfter) < renewBefore(cert)
}

// maybeRenew renews the certificate when it is due. Failure is not fatal
// while the old certificate still works; ErrReenrollRequired is returned
// so the caller can stop.
func (a *Agent) maybeRenew(ctx context.Context) error {
	if !a.needsRenew() {
		return nil
	}
	cfg := a.snapshot()
	if err := renew(ctx, &cfg, addrsOf(a.candidates(ctx))); err != nil {
		if errors.Is(err, ErrReenrollRequired) {
			return fmt.Errorf("%w (%v)", ErrReenrollRequired, err)
		}
		a.Log.Warn("certificate renewal failed", "err", err)
		return err
	}
	a.Log.Info("certificate renewed")
	return nil
}
