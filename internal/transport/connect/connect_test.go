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
	"github.com/wilminator/patchwright/internal/transport/winrpc"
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
	keyCred = &model.Credential{Name: "deploy", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "patch", Sudo: true}
	keySec  = model.Secret{PrivateKey: "KEY", Passphrase: "pp"}
	winCred = &model.Credential{Name: "win", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsNTLM, Username: `CORP\patch`}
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
	if _, err := Dial(context.Background(), srv, keyCred, keySec, nil); err == nil || !strings.Contains(err.Error(), "stores no password") {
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

	cred := &model.Credential{Name: "ad", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsKerberos, Username: "svc@corp.example.com"}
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

func TestFallbackFromWinRMToRPC(t *testing.T) {
	stubDialers(t, nil, errors.New("dial tcp w:5986: i/o timeout"))
	var rpcCfgs []winrpc.Config
	old := dialRPC
	t.Cleanup(func() { dialRPC = old })
	dialRPC = func(_ context.Context, cfg winrpc.Config) (transport.Transport, error) {
		rpcCfgs = append(rpcCfgs, cfg)
		return fake.New(transport.RPC), nil
	}
	srv := model.Server{Name: "win1", Address: "win1.corp.example.com", Port: 5986, Transports: []string{"winrm", "rpc"}}
	tr, err := Dial(context.Background(), srv, winCred, winSec, nil)
	if err != nil || tr.Kind() != transport.RPC {
		t.Fatalf("got %v, %v", tr, err)
	}
	c := rpcCfgs[0]
	if c.Port != 0 || c.Address != "win1.corp.example.com" || c.Username != `CORP\patch` || c.Password != "pw" || c.Auth != winrpc.AuthNTLM {
		t.Errorf("rpc config %+v (the WinRM port must not carry over to SMB)", c)
	}

	// winrm_kerberos selects Kerberos over RPC too.
	KerberosConfig = "/etc/krb5-test.conf"
	t.Cleanup(func() { KerberosConfig = "" })
	krbCred := &model.Credential{Name: "k", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsKerberos, Username: "patch@corp.example.com"}
	srv.Transports = []string{"rpc"}
	srv.Port = 0
	if _, err := Dial(context.Background(), srv, krbCred, winSec, nil); err != nil {
		t.Fatal(err)
	}
	if c := rpcCfgs[1]; c.Auth != winrpc.AuthKerberos || c.Krb5Conf != "/etc/krb5-test.conf" {
		t.Errorf("kerberos rpc config %+v", c)
	}

	// A key-only login has no password for SMB.
	_, err = Dial(context.Background(), srv, keyCred, keySec, nil)
	if err == nil || !strings.Contains(err.Error(), "stores no password") {
		t.Errorf("ssh_key over rpc: %v", err)
	}
}

func TestSSHUsernameDropsDotBackslash(t *testing.T) {
	s := stubDialers(t, nil, nil)
	srv := model.Server{Name: "win2", Address: "w", Transports: []string{"ssh"}}
	cred := *winCred
	cred.Username = `.\pwremote`
	if _, err := Dial(context.Background(), srv, &cred, winSec, nil); err != nil {
		t.Fatal(err)
	}
	if got := s.sshCfgs[0].Username; got != "pwremote" {
		t.Errorf("ssh username %q, want pwremote", got)
	}
	for in, want := range map[string]string{`CORP\patch`: `CORP\patch`, "patch@corp.example": "patch@corp.example", "root": "root"} {
		if got := sshUsername(in); got != want {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

func TestSSHConfigSudoPassword(t *testing.T) {
	srv := model.Server{Name: "s", Address: "10.0.0.1"}
	// A password login answers sudo with the same password.
	cred := &model.Credential{Name: "c", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword, Username: "svc", Sudo: true, SudoPassword: true}
	cfg, err := sshConfig(srv, cred, model.Secret{Password: "login"}, 0, nil)
	if err != nil || cfg.SudoPassword != "login" {
		t.Fatalf("password login: %v %q", err, cfg.SudoPassword)
	}
	// A certificate login needs the separate sudo password.
	cred = &model.Credential{Name: "c", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthCert, Username: "svc", Sudo: true, SudoPassword: true}
	if _, err := sshConfig(srv, cred, model.Secret{PrivateKey: "k", Certificate: "c"}, 0, nil); err == nil {
		t.Fatal("no sudo password stored, but no error")
	}
	cfg, err = sshConfig(srv, cred, model.Secret{PrivateKey: "k", Certificate: "c", SudoPassword: "sp"}, 0, nil)
	if err != nil || cfg.SudoPassword != "sp" {
		t.Fatalf("cert login: %v %q", err, cfg.SudoPassword)
	}
	// Off means sudo -n.
	cred.SudoPassword = false
	if cfg, _ = sshConfig(srv, cred, model.Secret{PrivateKey: "k", Certificate: "c", SudoPassword: "sp"}, 0, nil); cfg.SudoPassword != "" {
		t.Fatal("sudo password used while the option is off")
	}
}

func TestSSHConfigUsesTheSSHLoginName(t *testing.T) {
	srv := model.Server{Name: "s", Address: "10.0.0.1"}
	cred := &model.Credential{Name: "c", AccountType: model.AccountDirectory, SSHAuth: model.SSHAuthPassword, WindowsAuth: model.WindowsKerberos, Username: "svc@corp.example.com", SSHUsername: `CORP\svc`}
	cfg, err := sshConfig(srv, cred, model.Secret{Password: "p"}, 0, nil)
	if err != nil || cfg.Username != `CORP\svc` {
		t.Fatalf("%v %q", err, cfg.Username)
	}
	cred.SSHUsername = ""
	if cfg, _ = sshConfig(srv, cred, model.Secret{Password: "p"}, 0, nil); cfg.Username != "svc@corp.example.com" {
		t.Fatalf("default login %q", cfg.Username)
	}
}

// One directory account signs in with its password on Windows (Kerberos) and
// with a certificate or key over SSH, using the one login name.
func TestOneAccountServesBothTransports(t *testing.T) {
	srv := model.Server{Name: "s", Address: "host.corp.example.com"}
	cred := &model.Credential{Name: "svc", AccountType: model.AccountDirectory, SSHAuth: model.SSHAuthKey,
		WindowsAuth: model.WindowsKerberos, Username: "svc@corp.example.com"}
	sec := model.Secret{Password: "pw", PrivateKey: "KEY"}
	sc, err := sshConfig(srv, cred, sec, 0, nil)
	if err != nil || sc.PrivateKey != "KEY" || sc.Password != "" || sc.Username != "svc@corp.example.com" {
		t.Fatalf("ssh %+v %v", sc, err)
	}
	wc, err := winrmConfig(srv, cred, sec, 0)
	if err != nil || wc.Password != "pw" || wc.Auth != winrm.AuthKerberos || wc.Username != "svc@corp.example.com" {
		t.Fatalf("winrm %+v %v", wc, err)
	}
	// A local Windows account: bare name for NTLM; OpenSSH takes the same name.
	loc := &model.Credential{Name: "admin", AccountType: model.AccountWindowsLocal, WindowsAuth: model.WindowsNTLM, SSHAuth: model.SSHAuthPassword, Username: `.\admin`}
	if sc, _ := sshConfig(srv, loc, model.Secret{Password: "p"}, 0, nil); sc.Username != "admin" {
		t.Errorf("windows ssh login %q", sc.Username)
	}
	if wc, _ := winrmConfig(srv, loc, model.Secret{Password: "p"}, 0); wc.Username != `.\admin` || wc.Auth == winrm.AuthKerberos {
		t.Errorf("windows ntlm %+v", wc)
	}
}
