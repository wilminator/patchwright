package sshca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/connect"
	tssh "github.com/wilminator/patchwright/internal/transport/ssh"
)

// A real SSH server that only trusts the CA: Patchwright's certificate gets
// a session, a plain key does not.
func TestCertificateSignsInToACATrustingServer(t *testing.T) {
	clock := time.Now()
	s, m, _ := newSvc(&clock)
	ctx := context.Background()
	if err := s.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	caPub, _, _, _, _ := gossh.ParseAuthorizedKey([]byte(m.keys[0].PublicKey))

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := gossh.NewSignerFromKey(hostPriv)
	var gotUser string
	checker := &gossh.CertChecker{
		IsUserAuthority: func(k gossh.PublicKey) bool { return string(k.Marshal()) == string(caPub.Marshal()) },
		Clock:           func() time.Time { return clock },
	}
	cfg := &gossh.ServerConfig{PublicKeyCallback: func(c gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
		gotUser = c.User()
		return checker.Authenticate(c, k)
	}}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := gossh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go gossh.DiscardRequests(reqs)
				for range chans {
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)

	cred := model.Credential{ID: 1, Name: "prod linux", AccountType: model.AccountDirectory, SSHAuth: model.SSHAuthCert, Username: `CORP\svc-patch`, Sudo: true}
	key, cert, _, err := s.IssueFor(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	// Go through the real connect layer, as a job does.
	srv := model.Server{Name: "web1", Address: "127.0.0.1", Port: addr.Port, Transports: []string{string(transport.SSH)}}
	tr, err := connect.Dial(ctx, srv, &cred, model.Secret{PrivateKey: key, Certificate: cert}, func(string, string) error { return nil })
	if err != nil {
		t.Fatalf("certificate sign-in failed: %v", err)
	}
	tr.Close()
	if gotUser != `CORP\svc-patch` {
		t.Fatalf("server saw user %q", gotUser)
	}

	// A bare key without a certificate is refused, and so is a certificate
	// after it expired.
	_, err = tssh.Dial(ctx, tssh.Config{Address: "127.0.0.1", Port: addr.Port, Username: "svc", PrivateKey: key,
		OnNewHostKey: func(string, string) error { return nil }})
	if err == nil {
		t.Fatal("a key with no certificate signed in")
	}
	clock = clock.Add(time.Hour)
	if _, err = tssh.Dial(ctx, tssh.Config{Address: "127.0.0.1", Port: addr.Port, Username: `CORP\svc-patch`, PrivateKey: key, Certificate: cert,
		OnNewHostKey: func(string, string) error { return nil }}); err == nil {
		t.Fatal("an expired certificate signed in")
	}
	// A credential with no issued certificate fails clearly.
	if _, err := connect.Dial(ctx, srv, &cred, model.Secret{}, nil); err == nil {
		t.Fatal("ssh_cert without a certificate connected")
	}
}
