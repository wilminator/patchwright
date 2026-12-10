package gateway_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/agent"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/pki"
)

// TestUninstallOpRoundTrip: the server's uninstall request reaches the
// agent's OnUninstall with its options, and an agent process without a
// handler (or one that refuses) answers with an error the server sees.
func TestUninstallOpRoundTrip(t *testing.T) {
	e := startGateway(t)
	cfg := e.enroll(t)
	var mu sync.Mutex
	var got []agent.UninstallRequest
	refuse := false
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	a := &agent.Agent{Config: cfg, OnUninstall: func(r agent.UninstallRequest) error {
		mu.Lock()
		defer mu.Unlock()
		if refuse {
			return errRefused
		}
		got = append(got, r)
		return nil
	}}
	go func() { _ = a.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitConnected(t, e.gw, cfg.AgentID)

	if err := e.gw.Uninstall(context.Background(), cfg.AgentID, gateway.UninstallOptions{Purge: true, KeepAccount: true}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(got) != 1 || !got[0].Purge || !got[0].KeepAccount {
		t.Fatalf("agent got %+v", got)
	}
	refuse = true
	mu.Unlock()
	if err := e.gw.Uninstall(context.Background(), cfg.AgentID, gateway.UninstallOptions{}); err == nil {
		t.Fatal("refusal not reported")
	}
}

func TestUninstallUnsupported(t *testing.T) {
	e := startGateway(t)
	cfg := e.enroll(t)
	runAgent(t, cfg) // no OnUninstall
	waitConnected(t, e.gw, cfg.AgentID)
	if err := e.gw.Uninstall(context.Background(), cfg.AgentID, gateway.UninstallOptions{}); err == nil {
		t.Fatal("expected error from agent without uninstall handler")
	}
	if err := e.gw.Uninstall(context.Background(), "agt_nobody", gateway.UninstallOptions{}); err == nil {
		t.Fatal("expected not connected")
	}
}

type refusedErr struct{}

func (refusedErr) Error() string { return "refused for test" }

var errRefused = refusedErr{}

// serialStore adds a revoked-serial list and last-seen recording to the
// memory store, like the Postgres store does.
type serialStore struct {
	*gateway.MemoryStore
	mu      sync.Mutex
	revoked map[string]bool
	touched int
}

func (s *serialStore) IsCertRevoked(_ context.Context, serial string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[serial], nil
}

func (s *serialStore) TouchAgent(context.Context, string, time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touched++
	return nil
}

func startWithStore(t *testing.T, st gateway.EnrollmentStore) (*gateway.Gateway, string) {
	t.Helper()
	ca, _ := pki.NewCA("ca")
	gw, err := gateway.New(gateway.Config{CA: ca, Store: st, Hostnames: []string{"127.0.0.1"},
		HeartbeatInterval: 50 * time.Millisecond, SeenEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = gw.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return gw, ln.Addr().String()
}

func TestRevokedSerialRefused(t *testing.T) {
	st := &serialStore{MemoryStore: gateway.NewMemoryStore(), revoked: map[string]bool{}}
	gw, addr := startWithStore(t, st)
	ctx := context.Background()
	tok, _ := gw.CreateEnrollmentToken(ctx, time.Hour, nil)
	cfg, err := agent.Enroll(ctx, agent.EnrollOptions{Server: addr, Token: tok, CAFingerprint: gw.CAFingerprint(), Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := st.GetAgent(ctx, cfg.AgentID)
	st.mu.Lock()
	st.revoked[rec.CertSerial] = true // agent record itself still "not revoked"
	st.mu.Unlock()
	runAgent(t, cfg)
	time.Sleep(500 * time.Millisecond)
	if len(gw.Agents()) != 0 {
		t.Fatal("agent with revoked certificate serial connected")
	}
	if err := agent.Renew(ctx, cfg); err == nil {
		t.Fatal("revoked serial renewed")
	}
}

// TestRevokedWhileConnected: revoking in the store (as another process's
// API would) closes a live tunnel at the next periodic check, and last
// seen is recorded while connected.
func TestRevokedWhileConnected(t *testing.T) {
	st := &serialStore{MemoryStore: gateway.NewMemoryStore(), revoked: map[string]bool{}}
	gw, addr := startWithStore(t, st)
	ctx := context.Background()
	tok, _ := gw.CreateEnrollmentToken(ctx, time.Hour, nil)
	cfg, err := agent.Enroll(ctx, agent.EnrollOptions{Server: addr, Token: tok, CAFingerprint: gw.CAFingerprint(), Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	runAgent(t, cfg)
	waitConnected(t, gw, cfg.AgentID)
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.mu.Lock()
		n := st.touched
		st.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("last seen never recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
	rec, _ := st.GetAgent(ctx, cfg.AgentID)
	rec.Revoked = true
	_ = st.SaveAgent(ctx, rec)
	deadline = time.Now().Add(5 * time.Second)
	for len(gw.Agents()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("revoked agent's tunnel stayed open")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
