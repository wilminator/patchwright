package gateway_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/agent"
	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/transport"
)

type env struct {
	gw   *gateway.Gateway
	ca   *pki.CA
	addr string
}

func startGateway(t *testing.T) *env {
	t.Helper()
	ca, err := pki.NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{CA: ca, Hostnames: []string{"127.0.0.1"}, HeartbeatInterval: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = gw.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return &env{gw: gw, ca: ca, addr: ln.Addr().String()}
}

func (e *env) enroll(t *testing.T) *agent.Config {
	t.Helper()
	tok, err := e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agent.Enroll(context.Background(), agent.EnrollOptions{
		Server: e.addr, Token: tok, CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// runAgent starts an agent and returns a func that stops it and waits until
// its Run has returned (so it can no longer reconnect). The same func runs
// at cleanup; calling it twice is fine.
func runAgent(t *testing.T, cfg *agent.Config) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = (&agent.Agent{Config: cfg}).Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

// waitSession polls until the gateway's only session is for id and ok
// accepts its connect time, and returns it. Polling a condition (instead of
// sleeping a fixed time) keeps the test correct on a slow, loaded machine.
func waitSession(t *testing.T, gw *gateway.Gateway, id string, ok func(connectedAt time.Time) bool) gateway.AgentInfo {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if as := gw.Agents(); len(as) == 1 && as[0].ID == id && ok(as[0].ConnectedAt) {
			return as[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no matching session for %s; have %+v", id, gw.Agents())
	return gateway.AgentInfo{}
}

func waitConnected(t *testing.T, gw *gateway.Gateway, id string) gateway.AgentInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, a := range gw.Agents() {
			if a.ID == id {
				return a
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("agent %s never connected", id)
	return gateway.AgentInfo{}
}

func TestEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	e := startGateway(t)
	cfg := e.enroll(t)
	if !strings.HasPrefix(cfg.AgentID, "agt_") {
		t.Fatalf("agent id %q", cfg.AgentID)
	}
	stopFirst := runAgent(t, cfg)
	info := waitConnected(t, e.gw, cfg.AgentID)
	if info.OS != runtime.GOOS || info.Hostname == "" {
		t.Fatalf("info %+v", info)
	}

	tr, err := e.gw.Transport(cfg.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Kind() != transport.Agent {
		t.Fatal("kind")
	}
	ctx := context.Background()

	var live bytes.Buffer
	res, err := tr.Run(ctx, transport.Command{Shell: transport.POSIX, Script: "echo hi", Stdout: &live})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || string(res.Stdout) != "hi\n" || live.String() != "hi\n" {
		t.Fatalf("echo: %+v live=%q", res, live.String())
	}

	res, err = tr.Run(ctx, transport.Command{Shell: transport.POSIX, Script: "echo oops >&2; exit 3"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || string(res.Stderr) != "oops\n" {
		t.Fatalf("fail: %+v", res)
	}

	start := time.Now()
	_, err = tr.Run(ctx, transport.Command{Script: "sleep 10", Timeout: 300 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("timeout: err=%v after %v", err, time.Since(start))
	}

	dst := filepath.Join(t.TempDir(), "sub", "file.txt")
	if err := tr.Put(ctx, dst, strings.NewReader("payload"), 0o640); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "payload" {
		t.Fatalf("put content %q %v", b, err)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	// Unknown-size reader is spooled and still works.
	big := bytes.Repeat([]byte("x"), 3<<20)
	if err := tr.Put(ctx, dst, struct{ *bytes.Reader }{bytes.NewReader(big)}, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); len(b) != len(big) {
		t.Fatalf("big put: %d bytes", len(b))
	}
	if err := tr.Put(ctx, "relative/path", strings.NewReader("x"), 0o600); err == nil {
		t.Fatal("relative put should fail")
	}
	// The stream is still usable after a failed put.
	if _, err := e.gw.Ping(ctx, cfg.AgentID); err != nil {
		t.Fatal(err)
	}

	// A second connection for the same agent replaces the first. Both
	// processes hold the same identity, so after being replaced the first
	// one would reconnect (after its backoff) and replace the second, and
	// the two would keep evicting each other. That is real behaviour (two
	// hosts sharing one key), but it makes the Run below race a session
	// teardown. So: wait for the replacement, then stop the first agent for
	// good and wait until the surviving session is one that connected after
	// it was gone, which can only be the second agent's.
	runAgent(t, cfg)
	second := waitSession(t, e.gw, cfg.AgentID, func(at time.Time) bool { return at.After(info.ConnectedAt) })
	stopFirst()
	stopped := time.Now()
	// Either the second agent's original session survived, or the first
	// agent evicted it and the second reconnected after the first was gone.
	waitSession(t, e.gw, cfg.AgentID, func(at time.Time) bool { return at.Equal(second.ConnectedAt) || at.After(stopped) })
	if res, err := tr.Run(ctx, transport.Command{Script: "echo again"}); err != nil || string(res.Stdout) != "again\n" {
		t.Fatalf("after replace: %+v %v", res, err)
	}
}

func TestRenew(t *testing.T) {
	e := startGateway(t)
	cfg := e.enroll(t)
	before, _ := os.ReadFile(filepath.Join(cfg.Dir, agent.CertFile))
	if err := agent.Renew(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(cfg.Dir, agent.CertFile))
	if bytes.Equal(before, after) {
		t.Fatal("cert unchanged")
	}
}

func TestTokenReuseAndExpiry(t *testing.T) {
	e := startGateway(t)
	ctx := context.Background()
	opts := func(tok string) agent.EnrollOptions {
		return agent.EnrollOptions{Server: e.addr, Token: tok, CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir()}
	}
	tok, _ := e.gw.CreateEnrollmentToken(ctx, time.Hour, nil)
	if _, err := agent.Enroll(ctx, opts(tok)); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(ctx, opts(tok)); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("reused token: %v", err)
	}
	exp, _ := e.gw.CreateEnrollmentToken(ctx, time.Millisecond, nil)
	time.Sleep(5 * time.Millisecond)
	if _, err := agent.Enroll(ctx, opts(exp)); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err := agent.Enroll(ctx, opts("pwe_made_up")); err == nil {
		t.Fatal("unknown token accepted")
	}
}

func TestWrongFingerprint(t *testing.T) {
	e := startGateway(t)
	other, _ := pki.NewCA("other")
	tok, _ := e.gw.CreateEnrollmentToken(context.Background(), time.Hour, nil)
	_, err := agent.Enroll(context.Background(), agent.EnrollOptions{
		Server: e.addr, Token: tok, CAFingerprint: other.Fingerprint(), Dir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("want fingerprint error, got %v", err)
	}
	// The token must not have been consumed by the failed attempt.
	if _, err := agent.Enroll(context.Background(), agent.EnrollOptions{
		Server: e.addr, Token: tok, CAFingerprint: e.gw.CAFingerprint(), Dir: t.TempDir(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestForeignCertRejected(t *testing.T) {
	e := startGateway(t)
	other, _ := pki.NewCA("rogue")
	keyPEM, csrPEM, _ := pki.NewKeyAndCSR("x")
	cert, err := other.SignAgentCSR(csrPEM, "agt_rogue", 0)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(pki.EncodeCertPEM(cert.Raw), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{
		InsecureSkipVerify: true, Certificates: []tls.Certificate{pair},
		NextProtos: []string{agentproto.ALPNTunnel}, MinVersion: tls.VersionTLS13,
	})
	if err == nil {
		// With TLS 1.3 the server's rejection of our cert arrives after the
		// client considers the handshake done; it shows up on first read.
		_ = agentproto.WriteJSON(conn, agentproto.Hello{Hostname: "rogue"})
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	if err == nil {
		t.Fatal("foreign certificate accepted")
	}
	time.Sleep(100 * time.Millisecond)
	if len(e.gw.Agents()) != 0 {
		t.Fatal("rogue agent registered")
	}
	if _, err := e.gw.Transport("agt_rogue"); !errors.Is(err, gateway.ErrNotConnected) {
		t.Fatalf("got %v", err)
	}
}

func TestRevokedAgentRefused(t *testing.T) {
	store := gateway.NewMemoryStore()
	ca, _ := pki.NewCA("ca")
	gw, _ := gateway.New(gateway.Config{CA: ca, Store: store, Hostnames: []string{"127.0.0.1"}})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gw.Serve(ctx, ln)
	tok, _ := gw.CreateEnrollmentToken(ctx, time.Hour, nil)
	cfg, err := agent.Enroll(ctx, agent.EnrollOptions{Server: ln.Addr().String(), Token: tok, CAFingerprint: gw.CAFingerprint(), Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := store.GetAgent(ctx, cfg.AgentID)
	rec.Revoked = true
	_ = store.SaveAgent(ctx, rec)
	runAgent(t, cfg)
	time.Sleep(500 * time.Millisecond)
	if len(gw.Agents()) != 0 {
		t.Fatal("revoked agent connected")
	}
	if err := agent.Renew(ctx, cfg); err == nil {
		t.Fatal("revoked agent renewed")
	}
}
