// Package gateway is the server side of the agent tunnel. It accepts
// outbound connections from patchwright-agent processes, keeps a registry of
// who is connected, and hands workers a transport.Transport per agent so jobs
// run through the exact same code path as SSH and WinRM.
//
// # One port, two protocols
//
// The gateway listens on a single TLS port (default :8443) and uses ALPN,
// a field in the TLS handshake where the client says which protocol it wants:
//
//   - "http/1.1": ordinary HTTPS for enrollment, certificate renewal and
//     agent binary downloads. A client certificate is optional here, because
//     an agent that is enrolling does not have one yet.
//   - agentproto.ALPNTunnel: the long-lived tunnel. A client certificate
//     signed by our CA is mandatory.
//
// One port means one firewall rule and one load balancer entry. The cost is
// that the TLS layer must accept connections without client certs
// (VerifyClientCertIfGiven); the tunnel handler then refuses any connection
// that did not present a verified one.
//
// net/http has a hook for exactly this, http.Server.TLSNextProto: after the
// handshake, if the negotiated ALPN protocol has an entry there, the server
// gives the raw *tls.Conn to that function instead of speaking HTTP on it.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/pki"
)

// Config configures a Gateway.
type Config struct {
	// Addr is the TCP listen address for ListenAndServe, e.g. ":8443".
	Addr string
	// CA signs agent certificates and verifies them on connect. Required.
	CA *pki.CA
	// ServerCert is the gateway's TLS certificate. If nil, one is issued
	// from CA for Hostnames on startup. Its chain must include the CA cert,
	// because enrolling agents pin the CA by fingerprint.
	ServerCert *tls.Certificate
	// Hostnames are the DNS names / IPs placed in an auto-issued ServerCert.
	Hostnames []string
	// Store persists tokens and agent records. Defaults to a MemoryStore.
	Store EnrollmentStore
	// DownloadDir, if set, is served at /agent/v1/download/{os}/{arch}.
	// See DownloadHandler for the expected file names.
	DownloadDir string
	// HeartbeatInterval is how often the gateway pings each agent. Default 30s.
	HeartbeatInterval time.Duration
	// AgentCertValidity defaults to pki.AgentValidity (90 days).
	AgentCertValidity time.Duration
	// ExpiredCertGrace is how long after its certificate expired an agent
	// may still renew it (by proof of key possession, see
	// handleRenewExpired). It covers machines that were switched off for
	// longer than a certificate lifetime: a laptop in a drawer, a DR
	// server powered on twice a year. Default 180 days; negative disables
	// expired renewal entirely (such agents must be re-enrolled).
	ExpiredCertGrace time.Duration
	// DefaultServers returns the fleet-wide list of gateway addresses
	// agents should have (primary first). An agent whose own list (from
	// its Hello) differs is sent set_servers after it connects, unless its
	// AgentRecord carries a per-agent override, which wins. nil disables
	// the sync. Results are cached for serversCacheTTL.
	DefaultServers func(ctx context.Context) ([]string, error)
	// SeenEvery is how often a connected agent's last-seen time is written
	// to the store (when it implements SeenRecorder). Default 5 minutes:
	// fresh enough for "stale agent" detection measured in days, cheap
	// enough for thousands of agents.
	SeenEvery time.Duration
	Logger    *slog.Logger
}

// AgentInfo describes a connected agent.
type AgentInfo struct {
	ID         string `json:"id"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
	RemoteAddr string `json:"remote_addr"`
	// Servers is the agent's list of gateway addresses as last reported
	// or successfully set. nil for agents too old to report it.
	Servers []string `json:"servers,omitempty"`
	// Features are the optional ops the agent handles (agentproto
	// FeatureUpdate); LastUpdate is its last self-update outcome. Both are
	// empty for agents that predate them.
	Features    []string                 `json:"features,omitempty"`
	LastUpdate  *agentproto.UpdateReport `json:"last_update,omitempty"`
	ConnectedAt time.Time                `json:"connected_at"`
	LastSeen    time.Time                `json:"last_seen"`
}

// ErrNotConnected is returned when an agent has no live tunnel.
var ErrNotConnected = errors.New("gateway: agent not connected")

// Gateway accepts agent tunnels. Create one with New.
type Gateway struct {
	cfg    Config
	log    *slog.Logger
	tlsCfg *tls.Config

	mu       sync.Mutex
	sessions map[string]*session // by agent ID; at most one per agent

	// nonceKey signs renew-expired challenges (see nonce.go).
	nonceKey []byte

	serversMu      sync.Mutex
	serversCache   []string
	serversFetched time.Time
}

// session is one live tunnel.
type session struct {
	info AgentInfo // guarded by Gateway.mu
	mux  *yamux.Session
}

// New validates cfg and builds a Gateway.
func New(cfg Config) (*Gateway, error) {
	if cfg.CA == nil {
		return nil, errors.New("gateway: Config.CA is required")
	}
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 30 * time.Second
	}
	if cfg.AgentCertValidity <= 0 {
		cfg.AgentCertValidity = pki.AgentValidity
	}
	if cfg.ExpiredCertGrace == 0 {
		cfg.ExpiredCertGrace = DefaultExpiredCertGrace
	}
	if cfg.SeenEvery <= 0 {
		cfg.SeenEvery = 5 * time.Minute
	}
	if cfg.Addr == "" {
		cfg.Addr = ":8443"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.ServerCert == nil {
		hosts := cfg.Hostnames
		if len(hosts) == 0 {
			hosts = []string{"localhost", "127.0.0.1"}
		}
		c, err := cfg.CA.IssueServerCert(hosts, 0)
		if err != nil {
			return nil, err
		}
		cfg.ServerCert = &c
	}
	nk, err := deriveNonceKey(cfg.CA)
	if err != nil {
		return nil, err
	}
	g := &Gateway{cfg: cfg, log: cfg.Logger, sessions: map[string]*session{}, nonceKey: nk}
	g.tlsCfg = &tls.Config{
		MinVersion:   tls.VersionTLS13, // no legacy ciphers to configure or audit
		Certificates: []tls.Certificate{*cfg.ServerCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    cfg.CA.Pool(),
		NextProtos:   []string{agentproto.ALPNTunnel, "http/1.1"},
	}
	return g, nil
}

// ListenAndServe listens on Config.Addr and serves until ctx is cancelled.
func (g *Gateway) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", g.cfg.Addr)
	if err != nil {
		return err
	}
	return g.Serve(ctx, ln)
}

// Serve serves on an existing plain TCP listener (TLS is added here). It
// returns when ctx is cancelled, after closing every tunnel.
func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agentproto.PathEnroll, g.handleEnroll)
	mux.HandleFunc("POST "+agentproto.PathRenew, g.handleRenew)
	mux.HandleFunc("POST "+agentproto.PathRenewChallenge, g.handleRenewChallenge)
	mux.HandleFunc("POST "+agentproto.PathRenewExpired, g.handleRenewExpired)
	if g.cfg.DownloadDir != "" {
		mux.Handle("GET "+agentproto.PathDownload+"{os}/{arch}", DownloadHandler(g.cfg.DownloadDir))
	}
	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         g.tlsCfg,
		ReadHeaderTimeout: 10 * time.Second, // also bounds the TLS handshake
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			agentproto.ALPNTunnel: func(_ *http.Server, c *tls.Conn, _ http.Handler) { g.serveTunnel(ctx, c) },
		},
		ErrorLog: slog.NewLogLogger(g.log.Handler(), slog.LevelDebug),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		g.closeAll()
		return err
	case <-ctx.Done():
	}
	// Tunnels look like "active" connections to http.Server, so Shutdown
	// would wait for them forever. Close them first.
	g.closeAll()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return ctx.Err()
}

func (g *Gateway) closeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, s := range g.sessions {
		_ = s.mux.Close()
		delete(g.sessions, id)
	}
}

// serveTunnel runs one agent tunnel. It blocks until the tunnel ends, which
// is what TLSNextProto expects: the connection is closed when it returns.
func (g *Gateway) serveTunnel(ctx context.Context, c *tls.Conn) {
	st := c.ConnectionState()
	if len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 {
		g.log.Warn("tunnel refused: no client certificate", "remote", c.RemoteAddr())
		return
	}
	agentID := st.PeerCertificates[0].Subject.CommonName
	rec, err := g.cfg.Store.GetAgent(ctx, agentID)
	if err != nil || rec.Revoked {
		g.log.Warn("tunnel refused: unknown or revoked agent", "agent", agentID, "err", err)
		return
	}
	if g.certRevoked(ctx, st.PeerCertificates[0].SerialNumber.Text(16)) {
		g.log.Warn("tunnel refused: revoked certificate", "agent", agentID)
		return
	}

	// The agent speaks first with a Hello. Bound how long we wait for it so a
	// half-open connection cannot pin a goroutine.
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	var hello agentproto.Hello
	if err := agentproto.ReadJSON(c, &hello); err != nil {
		g.log.Warn("tunnel: bad hello", "agent", agentID, "err", err)
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	ycfg := yamuxConfig(g.cfg.HeartbeatInterval)
	mux, err := yamux.Server(c, ycfg)
	if err != nil {
		return
	}
	now := time.Now()
	s := &session{mux: mux, info: AgentInfo{
		ID: agentID, Hostname: hello.Hostname, OS: hello.OS, Arch: hello.Arch,
		Version: hello.Version, RemoteAddr: c.RemoteAddr().String(),
		ConnectedAt: now, LastSeen: now, Servers: hello.Servers,
		Features: hello.Features, LastUpdate: hello.Update,
	}}

	// A new session for the same agent replaces the old one. The usual cause
	// is the agent restarting or its network flapping before we noticed the
	// old TCP connection was dead; the newest connection is the one that works.
	g.mu.Lock()
	if old := g.sessions[agentID]; old != nil {
		_ = old.mux.Close()
	}
	g.sessions[agentID] = s
	g.mu.Unlock()
	g.log.Info("agent connected", "agent", agentID, "hostname", hello.Hostname, "version", hello.Version, "remote", c.RemoteAddr())

	rec.Hostname, rec.OS, rec.Arch, rec.Version, rec.LastSeenAt = hello.Hostname, hello.OS, hello.Arch, hello.Version, now
	rec.BootTime, rec.RebootNeeded = hello.BootTime, hello.RebootNeeded
	rec.Features, rec.Update = hello.Features, hello.Update
	if err := g.cfg.Store.SaveAgent(ctx, rec); err != nil {
		g.log.Warn("save agent", "agent", agentID, "err", err)
	}
	// Catch up on a central address change the agent missed while it was
	// offline. In a goroutine so a slow agent cannot delay the heartbeat
	// loop below.
	go g.syncServers(ctx, agentID, rec)

	// Heartbeat: yamux's own keepalive tears down dead connections; this
	// loop additionally records LastSeen for the UI.
	t := time.NewTicker(g.cfg.HeartbeatInterval)
	defer t.Stop()
	lastPersist := now
	for {
		select {
		case <-mux.CloseChan():
			g.drop(agentID, s)
			return
		case <-ctx.Done():
			_ = mux.Close()
			g.drop(agentID, s)
			return
		case <-t.C:
			if _, err := mux.Ping(); err != nil {
				_ = mux.Close()
				continue // CloseChan fires next
			}
			seen := time.Now()
			g.mu.Lock()
			s.info.LastSeen = seen
			g.mu.Unlock()
			if seen.Sub(lastPersist) < g.cfg.SeenEvery {
				continue
			}
			lastPersist = seen
			// Revocation is checked on connect; re-check now and then
			// too, because the API that revoked the agent may run in
			// another process and could not close this tunnel itself.
			cur, err := g.cfg.Store.GetAgent(ctx, agentID)
			if err == nil && cur.Revoked {
				g.log.Warn("closing tunnel: agent was revoked", "agent", agentID)
				_ = mux.Close()
				continue
			}
			// Re-check the address list too: an admin may have changed it
			// through an API process that has no access to this tunnel.
			if err == nil {
				go g.syncServers(ctx, agentID, cur)
			}
			if sr, ok := g.cfg.Store.(SeenRecorder); ok {
				if err := sr.TouchAgent(ctx, agentID, seen); err != nil {
					g.log.Warn("record last seen", "agent", agentID, "err", err)
				}
			}
		}
	}
}

// certRevoked asks the store's optional revocation list about a serial.
// A store error counts as "not revoked" (the agent-ID check above has
// already passed); failing closed here would let a database hiccup
// disconnect the whole fleet.
func (g *Gateway) certRevoked(ctx context.Context, serialHex string) bool {
	rc, ok := g.cfg.Store.(CertRevocationChecker)
	if !ok {
		return false
	}
	revoked, err := rc.IsCertRevoked(ctx, serialHex)
	if err != nil {
		g.log.Warn("certificate revocation check failed", "serial", serialHex, "err", err)
		return false
	}
	return revoked
}

// drop removes s from the registry unless it was already replaced.
func (g *Gateway) drop(agentID string, s *session) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sessions[agentID] == s {
		delete(g.sessions, agentID)
		g.log.Info("agent disconnected", "agent", agentID)
	}
}

func (g *Gateway) session(agentID string) (*session, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[agentID]
	if s == nil || s.mux.IsClosed() {
		return nil, fmt.Errorf("%w: %s", ErrNotConnected, agentID)
	}
	return s, nil
}

// Agents lists connected agents, sorted by ID.
func (g *Gateway) Agents() []AgentInfo {
	g.mu.Lock()
	out := make([]AgentInfo, 0, len(g.sessions))
	for _, s := range g.sessions {
		out = append(out, s.info)
	}
	g.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Disconnect closes an agent's tunnel, e.g. right after revoking it.
func (g *Gateway) Disconnect(agentID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.sessions[agentID]; s != nil {
		_ = s.mux.Close()
		delete(g.sessions, agentID)
	}
}

// CAFingerprint is what admins pass to `patchwright-agent install --ca-fingerprint`.
func (g *Gateway) CAFingerprint() string { return g.cfg.CA.Fingerprint() }

// CreateEnrollmentToken makes a one-time token valid for ttl. serverID, if
// non-nil, links the agent that enrolls with it to an existing server
// record. The plain token is returned exactly once; only its hash is stored.
func (g *Gateway) CreateEnrollmentToken(ctx context.Context, ttl time.Duration, serverID *int64) (string, error) {
	return IssueEnrollmentToken(ctx, g.cfg.Store, ttl, serverID, "")
}

// IssueEnrollmentToken generates a token, stores its hash in st and returns
// the plain token. It is a free function (not only a Gateway method) so the
// API role, which may run in a different process than the gateway, can
// issue tokens straight into the shared database.
func IssueEnrollmentToken(ctx context.Context, st EnrollmentStore, ttl time.Duration, serverID *int64, createdBy string) (string, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := "pwe_" + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	err := st.CreateEnrollmentToken(ctx, EnrollmentToken{
		Hash: HashToken(token), ServerID: serverID, CreatedBy: createdBy, CreatedAt: now, ExpiresAt: now.Add(ttl),
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// HashToken is how tokens are stored: hex SHA-256.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newAgentID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agt_" + hex.EncodeToString(b), nil
}

// yamuxConfig is shared by both ends (the agent package has its own copy
// with identical values; keep them in sync).
func yamuxConfig(keepAlive time.Duration) *yamux.Config {
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = true
	c.KeepAliveInterval = keepAlive
	c.LogOutput = io.Discard
	return c
}
