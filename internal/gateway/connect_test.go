package gateway_test

// Tests for how agents connect: fallback addresses, central address
// changes (set_servers), HTTP CONNECT proxies and renewal of expired
// certificates.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/agent"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/pki"
)

// gwEnv is a gateway with a store and CA the test can reach into.
type gwEnv struct {
	gw    *gateway.Gateway
	ca    *pki.CA
	store *gateway.MemoryStore
	addr  string
}

func startEnv(t *testing.T, mod func(*gateway.Config)) *gwEnv {
	t.Helper()
	ca := oldCA(t)
	st := gateway.NewMemoryStore()
	cfg := gateway.Config{CA: ca, Store: st, Hostnames: []string{"127.0.0.1"},
		HeartbeatInterval: 50 * time.Millisecond, SeenEvery: 100 * time.Millisecond}
	if mod != nil {
		mod(&cfg)
	}
	gw, err := gateway.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = gw.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &gwEnv{gw: gw, ca: ca, store: st, addr: ln.Addr().String()}
}

func (e *gwEnv) enroll(t *testing.T, o agent.EnrollOptions) *agent.Config {
	t.Helper()
	tok, err := e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	o.Token, o.CAFingerprint, o.Dir = tok, e.gw.CAFingerprint(), t.TempDir()
	if len(o.Servers) == 0 {
		o.Servers = []string{e.addr}
	}
	cfg, err := agent.Enroll(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// oldCA makes a CA that has existed for two years. The expired-certificate
// tests need one: a client certificate that expired 100 days ago was issued
// even earlier, and a chain is only valid if the CA already existed then.
func oldCA(t *testing.T) *pki.CA {
	t.Helper()
	fresh, err := pki.NewCA("ca")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := *fresh.Cert
	tmpl.NotBefore = time.Now().Add(-2 * 365 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &fresh.Key.PublicKey, fresh.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pki.CA{Cert: cert, Key: fresh.Key}
}

// deadAddr returns a local address with nothing listening on it.
func deadAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestFallbackAddressAndLastGood(t *testing.T) {
	e := startEnv(t, nil)
	dead := deadAddr(t)
	// Enrollment itself falls back too: the dead primary is skipped.
	cfg := e.enroll(t, agent.EnrollOptions{Servers: []string{dead, e.addr}})
	if !slices.Equal(cfg.Servers, []string{dead, e.addr}) || cfg.Server != dead {
		t.Fatalf("saved servers %v / server %q", cfg.Servers, cfg.Server)
	}
	runAgent(t, cfg)
	waitConnected(t, e.gw, cfg.AgentID)
	saved, err := agent.LoadConfig(cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if saved.LastGood != e.addr {
		t.Fatalf("last good = %q, want %q", saved.LastGood, e.addr)
	}
}

func TestLegacyConfigWithSingleServer(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, agent.ConfigFile), []byte(`{"server":"gw:8443","agent_id":"agt_x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := agent.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Servers, []string{"gw:8443"}) {
		t.Fatalf("servers %v", c.Servers)
	}
}

func TestSetServersPushAndSyncOnConnect(t *testing.T) {
	var mu sync.Mutex
	var want []string
	e := startEnv(t, func(c *gateway.Config) {
		c.DefaultServers = func(context.Context) ([]string, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(want), nil
		}
	})
	mu.Lock()
	want = []string{e.addr, "backup.example:8443"}
	mu.Unlock()
	cfg := e.enroll(t, agent.EnrollOptions{})
	stop := runAgent(t, cfg)
	waitConnected(t, e.gw, cfg.AgentID)

	// 1. After connecting, the gateway notices the agent's list differs
	// from the fleet-wide one and sends set_servers.
	saved := func() []string {
		c, err := agent.LoadConfig(cfg.Dir)
		if err != nil {
			return nil
		}
		return c.Servers
	}
	waitFor(t, "sync on connect", func() bool { return slices.Equal(saved(), []string{e.addr, "backup.example:8443"}) })

	// 2. An explicit push. The tunnel stays up (same session).
	before := waitConnected(t, e.gw, cfg.AgentID).ConnectedAt
	if err := e.gw.SetServers(context.Background(), cfg.AgentID, []string{e.addr, "other:1"}); err != nil {
		t.Fatal(err)
	}
	if got := saved(); !slices.Equal(got, []string{e.addr, "other:1"}) {
		t.Fatalf("after push: %v", got)
	}
	if info := waitConnected(t, e.gw, cfg.AgentID); !info.ConnectedAt.Equal(before) {
		t.Fatal("set_servers dropped the session")
	}

	// 3. Invalid lists are refused before they reach the agent.
	for _, bad := range [][]string{nil, {"no-port"}, {"h:99999"}, {"a:1", "a:1"}} {
		if err := e.gw.SetServers(context.Background(), cfg.AgentID, bad); err == nil {
			t.Errorf("list %v accepted", bad)
		}
	}
	// ...and by the agent itself, if something bypasses that check.
	a := &agent.Agent{Config: cfg}
	if err := a.SetServers([]string{"nope"}); err == nil {
		t.Error("agent accepted an invalid list")
	}
	stop()
	if _, err := os.Stat(filepath.Join(cfg.Dir, agent.ConfigFile)); err != nil {
		t.Fatal(err)
	}
}

// connectProxy is a minimal HTTP CONNECT proxy for tests. It records the
// CONNECT targets and Proxy-Authorization headers it saw.
type connectProxy struct {
	addr string
	// alias maps CONNECT targets to real addresses, so a test can use a
	// host name that only the proxy "resolves".
	alias   map[string]string
	mu      sync.Mutex
	targets []string
	auths   []string
}

func startProxy(t *testing.T) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *connectProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, req.Host)
	p.auths = append(p.auths, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()
	target := req.Host
	if a, ok := p.alias[target]; ok {
		target = a
	}
	up, err := net.Dial("tcp", target)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br); up.Close() }()
	_, _ = io.Copy(c, up)
}

func (p *connectProxy) seen() ([]string, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.targets), slices.Clone(p.auths)
}

func TestEnrollmentAndTunnelThroughProxy(t *testing.T) {
	e := startEnv(t, nil)
	p := startProxy(t)
	cfg := e.enroll(t, agent.EnrollOptions{Proxy: "http://alice:s3cret@" + p.addr})
	targets, auths := p.seen()
	if len(targets) != 1 || targets[0] != e.addr {
		t.Fatalf("enrollment did not go through the proxy: %v", targets)
	}
	runAgent(t, cfg)
	waitConnected(t, e.gw, cfg.AgentID)
	targets, auths = p.seen()
	if len(targets) < 2 {
		t.Fatalf("tunnel did not go through the proxy: %v", targets)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	for i, a := range auths {
		if a != want {
			t.Fatalf("CONNECT %d: Proxy-Authorization %q, want %q", i, a, want)
		}
	}
}

func TestProxyFromEnvironment(t *testing.T) {
	e := startEnv(t, nil)
	p := startProxy(t)
	// The Go proxy rules never proxy "localhost" or 127.0.0.1, so the agent
	// uses a made-up name that only the test proxy knows how to reach.
	// (That also proves the agent hands the NAME to the proxy rather than
	// resolving it itself, which is what makes proxies work for hosts
	// whose DNS is only visible to the proxy.)
	name := "gw.patchwright.invalid:8443"
	p.alias = map[string]string{name: e.addr}
	t.Setenv("HTTPS_PROXY", "http://"+p.addr)
	t.Setenv("NO_PROXY", "")
	e.enroll(t, agent.EnrollOptions{Servers: []string{name}, Proxy: agent.ProxyFromEnv})
	if targets, _ := p.seen(); len(targets) != 1 || targets[0] != name {
		t.Fatalf("enrollment with proxy=env did not use HTTPS_PROXY: %v", targets)
	}
	// Without proxy=env the environment is ignored: the agent dials the
	// name directly, which cannot resolve.
	tok, _ := e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	_, err := agent.Enroll(context.Background(), agent.EnrollOptions{Servers: []string{name}, Token: tok,
		CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir()})
	if err == nil {
		t.Fatal("direct enrollment to an unresolvable name succeeded")
	}
	if targets, _ := p.seen(); len(targets) != 1 {
		t.Fatalf("proxy used although the agent was not told to: %v", targets)
	}
	// NO_PROXY exempts the gateway host.
	t.Setenv("NO_PROXY", "gw.patchwright.invalid")
	tok, _ = e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	_, _ = agent.Enroll(context.Background(), agent.EnrollOptions{Servers: []string{name}, Token: tok,
		CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir(), Proxy: agent.ProxyFromEnv})
	if targets, _ := p.seen(); len(targets) != 1 {
		t.Fatalf("NO_PROXY ignored: %v", targets)
	}
}

func TestProxyAuthRequiredIsReported(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
		c.Close()
	}()
	_, err := agent.Enroll(context.Background(), agent.EnrollOptions{
		Servers: []string{"gw.example:8443"}, Token: "x", CAFingerprint: "SHA256:" + strings.Repeat("ab", 32),
		Dir: t.TempDir(), Proxy: "http://bob:topsecret@" + ln.Addr().String(),
	})
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("want a 407 error, got %v", err)
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("proxy password leaked into the error: %v", err)
	}
}

// expireCert replaces the agent's certificate with one for the same key
// that expired `ago`, and records it as the agent's current certificate.
func (e *gwEnv) expireCert(t *testing.T, cfg *agent.Config, ago time.Duration) {
	t.Helper()
	keyPEM, _ := os.ReadFile(cfg.Path(agent.KeyFile))
	key, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cfg.AgentID},
		NotBefore:    now.Add(-ago - 90*24*time.Hour),
		NotAfter:     now.Add(-ago),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, e.ca.Cert, &key.PublicKey, e.ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Path(agent.CertFile), pki.EncodeCertPEM(der), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, _ := e.store.GetAgent(context.Background(), cfg.AgentID)
	rec.CertSerial = serial.Text(16)
	_ = e.store.SaveAgent(context.Background(), rec)
}

func certNotAfter(t *testing.T, cfg *agent.Config) time.Time {
	b, _ := os.ReadFile(cfg.Path(agent.CertFile))
	c, err := pki.ParseCertPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return c.NotAfter
}

func TestExpiredCertRenewedWithinGrace(t *testing.T) {
	e := startEnv(t, nil)
	cfg := e.enroll(t, agent.EnrollOptions{})
	e.expireCert(t, cfg, 100*24*time.Hour) // offline for months
	// The agent renews on its own before dialing, then connects.
	runAgent(t, cfg)
	waitConnected(t, e.gw, cfg.AgentID)
	if na := certNotAfter(t, cfg); time.Until(na) < 80*24*time.Hour {
		t.Fatalf("certificate not renewed: not after %v", na)
	}
	rec, _ := e.store.GetAgent(context.Background(), cfg.AgentID)
	if rec.Revoked || rec.CertNotAfter.Before(time.Now()) {
		t.Fatalf("record %+v", rec)
	}
}

func TestExpiredCertBeyondGraceStopsAgent(t *testing.T) {
	e := startEnv(t, func(c *gateway.Config) { c.ExpiredCertGrace = 30 * 24 * time.Hour })
	cfg := e.enroll(t, agent.EnrollOptions{})
	e.expireCert(t, cfg, 31*24*time.Hour)
	if err := agent.Renew(context.Background(), cfg); !errors.Is(err, agent.ErrReenrollRequired) {
		t.Fatalf("Renew: want ErrReenrollRequired, got %v", err)
	}
	// Run gives up instead of looping forever.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := (&agent.Agent{Config: cfg}).Run(ctx); !errors.Is(err, agent.ErrReenrollRequired) {
		t.Fatalf("Run: want ErrReenrollRequired, got %v", err)
	}
}

func TestExpiredCertRefusedWhenRevoked(t *testing.T) {
	e := startEnv(t, nil)
	cfg := e.enroll(t, agent.EnrollOptions{})
	e.expireCert(t, cfg, 24*time.Hour)
	rec, _ := e.store.GetAgent(context.Background(), cfg.AgentID)
	rec.Revoked = true
	_ = e.store.SaveAgent(context.Background(), rec)
	if err := agent.Renew(context.Background(), cfg); !errors.Is(err, agent.ErrReenrollRequired) {
		t.Fatalf("want ErrReenrollRequired, got %v", err)
	}
}

func TestExpiredCertSupersededOrDisabled(t *testing.T) {
	e := startEnv(t, nil)
	cfg := e.enroll(t, agent.EnrollOptions{})
	e.expireCert(t, cfg, 24*time.Hour)
	// A newer certificate was issued since: the old one cannot be revived.
	rec, _ := e.store.GetAgent(context.Background(), cfg.AgentID)
	rec.CertSerial = "abcdef"
	_ = e.store.SaveAgent(context.Background(), rec)
	if err := agent.Renew(context.Background(), cfg); !errors.Is(err, agent.ErrReenrollRequired) {
		t.Fatalf("superseded: want ErrReenrollRequired, got %v", err)
	}

	off := startEnv(t, func(c *gateway.Config) { c.ExpiredCertGrace = -1 })
	cfg2 := off.enroll(t, agent.EnrollOptions{})
	off.expireCert(t, cfg2, time.Hour)
	if err := agent.Renew(context.Background(), cfg2); !errors.Is(err, agent.ErrReenrollRequired) {
		t.Fatalf("disabled: want ErrReenrollRequired, got %v", err)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"localhost:8443": true, "LOCALHOST:1": true, "127.0.0.1:8443": true, "127.8.9.1:1": true,
		"[::1]:8443": true, "0.0.0.0:8443": true, "pw.localhost:1": true,
		"pw.example.com:8443": false, "10.0.0.5:8443": false, "[2001:db8::1]:1": false, "localhost.example:1": false,
		"srv:corp.example.com": false, "srv:localhost": false,
	} {
		if got := gateway.IsLoopbackAddr(addr); got != want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

// srvResolver answers SRV lookups for the DNS discovery tests.
type srvResolver struct {
	recs map[string][]*net.SRV
}

func (r srvResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	if recs, ok := r.recs[name]; ok && service == "patchwright" && proto == "tcp" {
		return "_patchwright._tcp." + name + ".", recs, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func portOf(t *testing.T, addr string) uint16 {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

func TestEnrollAndConnectThroughSRV(t *testing.T) {
	e := startEnv(t, nil)
	dead := deadAddr(t)
	// Priority 0 is a dead gateway, priority 10 the live one, both by
	// name: the agent must fail over between SRV targets and remember the
	// resolved target that worked.
	res := srvResolver{recs: map[string][]*net.SRV{"corp.test": {
		{Target: "localhost.", Port: portOf(t, dead), Priority: 0, Weight: 10},
		{Target: "localhost.", Port: portOf(t, e.addr), Priority: 10, Weight: 10},
	}}}
	live := "localhost:" + strconv.Itoa(int(portOf(t, e.addr)))
	cfg := e.enroll(t, agent.EnrollOptions{Servers: []string{"srv:corp.test"}, Resolver: res})
	if !slices.Equal(cfg.Servers, []string{"srv:corp.test"}) || cfg.LastGood != live || cfg.LastGoodVia != "srv:corp.test" {
		t.Fatalf("enrolled config: servers %v last good %q via %q", cfg.Servers, cfg.LastGood, cfg.LastGoodVia)
	}
	// Start from a clean slate so Run has to discover the gateway itself.
	cfg.LastGood, cfg.LastGoodVia = "", ""
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = (&agent.Agent{Config: cfg, Resolver: res}).Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	info := waitConnected(t, e.gw, cfg.AgentID)
	if !slices.Equal(info.Servers, []string{"srv:corp.test"}) {
		t.Fatalf("hello reported %v", info.Servers)
	}
	waitFor(t, "last good saved", func() bool {
		saved, err := agent.LoadConfig(cfg.Dir)
		return err == nil && saved.LastGood == live && saved.LastGoodVia == "srv:corp.test"
	})
}

func TestSRVLookupFailureFallsThroughToStatic(t *testing.T) {
	e := startEnv(t, nil)
	res := srvResolver{} // every lookup fails
	cfg := e.enroll(t, agent.EnrollOptions{Servers: []string{"srv:broken.test", e.addr}, Resolver: res})
	if cfg.LastGood != e.addr || cfg.LastGoodVia != "" {
		t.Fatalf("last good %q via %q", cfg.LastGood, cfg.LastGoodVia)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = (&agent.Agent{Config: cfg, Resolver: res}).Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitConnected(t, e.gw, cfg.AgentID)

	// With nothing else to fall back on, enrollment explains the lookup.
	tok, _ := e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	_, err := agent.Enroll(context.Background(), agent.EnrollOptions{Servers: []string{"srv:broken.test"}, Resolver: res,
		Token: tok, CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "_patchwright._tcp") || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("enroll with failing lookup: %v", err)
	}
}

// TestSRVTargetIsTheTLSServerName checks that the agent sends the SRV
// target's name as SNI, not the discovery domain.
func TestSRVTargetIsTheTLSServerName(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sni := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni <- h.ServerName
			return nil, errors.New("recorded")
		}}).Handshake()
	}()
	res := srvResolver{recs: map[string][]*net.SRV{"corp.test": {{Target: "localhost.", Port: portOf(t, ln.Addr().String())}}}}
	_, err = agent.Enroll(context.Background(), agent.EnrollOptions{Servers: []string{"srv:corp.test"}, Resolver: res,
		Token: "x", CAFingerprint: "SHA256:" + strings.Repeat("ab", 32), Dir: t.TempDir()})
	if err == nil {
		t.Fatal("enrolled against a recorder")
	}
	select {
	case got := <-sni:
		if got != "localhost" {
			t.Fatalf("SNI %q, want the SRV target localhost", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no TLS handshake reached the SRV target")
	}
}
