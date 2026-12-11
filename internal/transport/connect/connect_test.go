package connect

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
	"github.com/wilminator/patchwright/internal/transport/ssh"
	"github.com/wilminator/patchwright/internal/transport/winrm"
)

// stubDialers replaces the real dialers for one test and records the
// configs they were called with.
type stubs struct {
	sshCfgs   []ssh.Config
	winrmCfgs []winrm.Config
}

func stubDialers(t *testing.T, sshErr, winrmErr error) *stubs {
	t.Helper()
	s := &stubs{}
	oldSSH, oldWinRM := dialSSH, dialWinRM
	t.Cleanup(func() { dialSSH, dialWinRM = oldSSH, oldWinRM })
	dialSSH = func(_ context.Context, cfg ssh.Config) (transport.Transport, error) {
		s.sshCfgs = append(s.sshCfgs, cfg)
		if sshErr != nil {
			return nil, sshErr
		}
		return fake.New(transport.SSH), nil
	}
	dialWinRM = func(_ context.Context, cfg winrm.Config) (transport.Transport, error) {
		s.winrmCfgs = append(s.winrmCfgs, cfg)
		if winrmErr != nil {
			return nil, winrmErr
		}
		return fake.New(transport.WinRM), nil
	}
	return s
}

var (
	keyCred = &model.Credential{Name: "deploy", Kind: model.CredSSHKey, Username: "patch", Sudo: true}
	keySec  = model.Secret{PrivateKey: "KEY", Passphrase: "pp"}
	winCred = &model.Credential{Name: "win", Kind: model.CredWinRMPassword, Username: `CORP\patch`}
	winSec  = model.Secret{Password: "pw"}
)

func TestSSHFirst(t *testing.T) {
	s := stubDialers(t, nil, nil)
	srv := model.Server{Name: "web1", Address: "10.0.0.5", Port: 2222, Transports: []string{"ssh", "winrm"}, HostKeyFingerprint: "SHA256:abc"}
	tr, err := Dial(context.Background(), srv, keyCred, keySec, nil)
	if err != nil || tr.Kind() != transport.SSH {
		t.Fatalf("got %v, %v", tr, err)
	}
	if len(s.winrmCfgs) != 0 {
		t.Error("winrm tried after ssh succeeded")
	}
	got := s.sshCfgs[0]
	if got.Address != "10.0.0.5" || got.Port != 2222 || got.Username != "patch" || !got.Sudo ||
		got.PrivateKey != "KEY" || got.Passphrase != "pp" || got.HostKeyFingerprint != "SHA256:abc" {
		t.Errorf("ssh config %+v", got)
	}
}

func TestFallbackToWinRM(t *testing.T) {
	s := stubDialers(t, errors.New("connection refused"), nil)
	srv := model.Server{Name: "win1", Address: "w", Port: 2200, Transports: []string{"ssh", "winrm"}, WinRMHTTPS: true, WinRMInsecure: true}
	tr, err := Dial(context.Background(), srv, winCred, winSec, nil)
	if err != nil || tr.Kind() != transport.WinRM {
		t.Fatalf("got %v, %v", tr, err)
	}
	if s.sshCfgs[0].Password != "pw" {
		t.Error("winrm_password credential should be usable for ssh")
	}
	w := s.winrmCfgs[0]
	if w.Port != 0 || w.UseHTTP || !w.Insecure || w.Username != `CORP\patch` || w.Password != "pw" {
		t.Errorf("winrm config %+v (port must fall back to default)", w)
	}
}

func TestAllFailJoinsErrors(t *testing.T) {
	stubDialers(t, errors.New("ssh boom"), errors.New("winrm boom"))
	srv := model.Server{Name: "x", Address: "x", Transports: []string{"ssh", "winrm", "telnet"}}
	_, err := Dial(context.Background(), srv, winCred, winSec, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"connect x", "ssh: ssh boom", "winrm: winrm boom", `unknown transport "telnet"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
}

func TestHostKeyMismatchStops(t *testing.T) {
	s := stubDialers(t, ssh.ErrHostKeyMismatch, nil)
	srv := model.Server{Name: "x", Address: "x", Transports: []string{"ssh", "winrm"}}
	_, err := Dial(context.Background(), srv, winCred, winSec, nil)
	if !errors.Is(err, ssh.ErrHostKeyMismatch) {
		t.Fatalf("err = %v", err)
	}
	if len(s.winrmCfgs) != 0 {
		t.Error("must not fall back after a host key mismatch")
	}
}

func TestAgent(t *testing.T) {
	s := stubDialers(t, errors.New("refused"), nil)
	srv := model.Server{Name: "x", Address: "x", Transports: []string{"agent", "ssh"}}
	_, err := Dial(context.Background(), srv, keyCred, keySec, nil)
	if !errors.Is(err, ErrAgentTransport) || len(s.sshCfgs) != 0 {
		t.Fatalf("err = %v, ssh tried %d", err, len(s.sshCfgs))
	}

	// ssh first, then agent: the ssh failure is reported with the sentinel.
	srv.Transports = []string{"ssh", "agent"}
	_, err = Dial(context.Background(), srv, keyCred, keySec, nil)
	if !errors.Is(err, ErrAgentTransport) || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}

	// DialDirect skips the agent.
	s = stubDialers(t, nil, nil)
	srv.Transports = []string{"agent", "ssh"}
	tr, err := DialDirect(context.Background(), srv, keyCred, keySec, nil)
	if err != nil || tr.Kind() != transport.SSH {
		t.Fatalf("got %v %v", tr, err)
	}
	srv.Transports = []string{"agent"}
	if _, err := DialDirect(context.Background(), srv, keyCred, keySec, nil); err == nil {
		t.Fatal("agent-only server should fail DialDirect")
	}
}

func TestInferredOrderAndCredentialChecks(t *testing.T) {
	s := stubDialers(t, nil, nil)
	tr, err := Dial(context.Background(), model.Server{Name: "x", Address: "x"}, winCred, winSec, nil)
	if err != nil || tr.Kind() != transport.WinRM || s.winrmCfgs[0].UseHTTP != true {
		t.Fatalf("inferred winrm: %v %v", tr, err)
	}
	if _, err := Dial(context.Background(), model.Server{Name: "x", Address: "x"}, nil, model.Secret{}, nil); err == nil {
		t.Fatal("no transports and no credential should fail")
	}

	srv := model.Server{Name: "x", Address: "x", Transports: []string{"winrm"}}
	if _, err := Dial(context.Background(), srv, keyCred, keySec, nil); err == nil || !strings.Contains(err.Error(), "cannot be used for winrm") {
		t.Fatalf("key credential for winrm: %v", err)
	}
	srv.Transports = []string{"ssh"}
	if _, err := Dial(context.Background(), srv, nil, model.Secret{}, nil); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Dial(context.Background(), srv, keyCred, model.Secret{}, nil); err == nil || !strings.Contains(err.Error(), "no private key") {
		t.Fatalf("err = %v", err)
	}
}

func TestOnNewHostKeyPassedThrough(t *testing.T) {
	s := stubDialers(t, nil, nil)
	called := false
	srv := model.Server{Name: "x", Address: "x", Transports: []string{"ssh"}}
	if _, err := Dial(context.Background(), srv, keyCred, keySec, func(string, string) error { called = true; return nil }); err != nil {
		t.Fatal(err)
	}
	_ = s.sshCfgs[0].OnNewHostKey("SHA256:x", "10.0.0.1")
	if !called {
		t.Fatal("callback not wired")
	}
}

func TestCancelledContext(t *testing.T) {
	stubDialers(t, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv := model.Server{Name: "x", Address: "x", Transports: []string{"ssh"}}
	if _, err := Dial(ctx, srv, keyCred, keySec, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestWinRMKerberosCredential(t *testing.T) {
	s := stubDialers(t, nil, nil)
	old := KerberosConfig
	KerberosConfig = "/run/config/krb5.conf"
	t.Cleanup(func() { KerberosConfig = old })

	cred := &model.Credential{Name: "ad", Kind: model.CredWinRMKerberos, Username: "svc@corp.example.com"}
	srv := model.Server{Name: "win1", Address: "win1.corp.example.com", WinRMHTTPS: true}
	// No transport list: inferred from the credential kind.
	tr, err := Dial(context.Background(), srv, cred, winSec, nil)
	if err != nil || tr.Kind() != transport.WinRM {
		t.Fatalf("got %v, %v", tr, err)
	}
	got := s.winrmCfgs[0]
	if got.Auth != winrm.AuthKerberos || got.Krb5Conf != "/run/config/krb5.conf" || got.Username != "svc@corp.example.com" || got.UseHTTP {
		t.Errorf("config: %+v", got)
	}

	// NTLM credentials stay NTLM.
	if _, err := Dial(context.Background(), srv, winCred, winSec, nil); err != nil {
		t.Fatal(err)
	}
	if s.winrmCfgs[1].Auth != winrm.AuthNTLM {
		t.Errorf("winrm_password switched to %q", s.winrmCfgs[1].Auth)
	}

	// The same account can log in over Windows OpenSSH with its password.
	srv.Transports = []string{"ssh"}
	if _, err := Dial(context.Background(), srv, cred, winSec, nil); err != nil {
		t.Fatal(err)
	}
	if s.sshCfgs[0].Password != "pw" {
		t.Errorf("ssh config: %+v", s.sshCfgs[0])
	}
}
