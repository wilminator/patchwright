package winrm

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/config"
)

func TestKerberosPrincipal(t *testing.T) {
	cases := []struct {
		in, realmOverride string
		user, realm       string
		wantErr           bool
	}{
		{in: "alice@corp.example.com", user: "alice", realm: "CORP.EXAMPLE.COM"},
		{in: "  alice@Corp.Example.com ", user: "alice", realm: "CORP.EXAMPLE.COM"},
		{in: `corp.example.com\alice`, user: "alice", realm: "CORP.EXAMPLE.COM"},
		{in: `CORP\alice`, wantErr: true}, // NetBIOS: realm unknown
		{in: `CORP\alice`, realmOverride: "corp.example.com", user: "alice", realm: "CORP.EXAMPLE.COM"},
		{in: "alice", wantErr: true},
		{in: "alice", realmOverride: "LAB.TEST", user: "alice", realm: "LAB.TEST"},
		{in: "@corp.example.com", wantErr: true},
	}
	for _, c := range cases {
		u, r, err := kerberosPrincipal(c.in, c.realmOverride)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: want error, got %s / %s", c.in, u, r)
			}
			continue
		}
		if err != nil || u != c.user || r != c.realm {
			t.Errorf("%q: got %q %q %v, want %q %q", c.in, u, r, err, c.user, c.realm)
		}
	}
	if ValidateKerberosUser(`CORP\alice`) == nil {
		t.Error("ValidateKerberosUser accepted a NetBIOS name")
	}
}

func TestKerberosRejectsIPAddress(t *testing.T) {
	for _, addr := range []string{"10.0.0.5", "::1", "[fe80::1]"} {
		_, err := Dial(context.Background(), Config{Address: addr, Username: "a@b.c", Password: "x", Auth: AuthKerberos})
		if !errors.Is(err, ErrKerberosNeedsHostname) {
			t.Errorf("%s: got %v", addr, err)
		}
	}
}

// The generated krb5.conf must parse with the same library that uses it,
// and must find KDCs through DNS (there is nothing else in it).
func TestGeneratedKrb5Conf(t *testing.T) {
	p, err := krb5ConfPath("", "CORP.EXAMPLE.COM")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := krb5ConfPath("", "CORP.EXAMPLE.COM")
	if err != nil || p2 != p {
		t.Fatalf("not cached: %s vs %s (%v)", p, p2, err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LibDefaults.DefaultRealm != "CORP.EXAMPLE.COM" || !cfg.LibDefaults.DNSLookupKDC || cfg.LibDefaults.UDPPreferenceLimit != 1 {
		t.Errorf("unexpected libdefaults: %+v", cfg.LibDefaults)
	}
	if got := cfg.ResolveRealm("web1.corp.example.com"); got != "CORP.EXAMPLE.COM" {
		t.Errorf("domain_realm: %s", got)
	}
}

func TestConfiguredKrb5Conf(t *testing.T) {
	if _, err := krb5ConfPath("/does/not/exist", "X.TEST"); err == nil {
		t.Error("missing configured file accepted")
	}
	f := t.TempDir() + "/krb5.conf"
	if err := os.WriteFile(f, []byte("[libdefaults]\n default_realm = X.TEST\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := krb5ConfPath(f, "X.TEST"); err != nil || p != f {
		t.Errorf("got %s %v", p, err)
	}
}

// Over HTTP the payload must still be encrypted (message encryption);
// over HTTPS TLS already does it.
func TestKerberosClientSettings(t *testing.T) {
	base := Config{Address: "web1.corp.example.com.", Username: "svc@corp.example.com", Password: "pw", Auth: AuthKerberos}

	cfg, _ := withDefaults(base)
	kc, err := kerberosClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if kc.Proto != "https" || kc.MessageEncryption || kc.Port != DefaultHTTPSPort {
		t.Errorf("https: %+v", kc)
	}
	if kc.SPN != "HTTP/web1.corp.example.com" || kc.Hostname != "web1.corp.example.com" {
		t.Errorf("trailing dot not removed: SPN %s host %s", kc.SPN, kc.Hostname)
	}
	if kc.Username != "svc" || kc.Realm != "CORP.EXAMPLE.COM" {
		t.Errorf("principal: %s @ %s", kc.Username, kc.Realm)
	}

	base.UseHTTP = true
	base.SPN = "HTTP/alias.corp.example.com"
	cfg, _ = withDefaults(base)
	kc, err = kerberosClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if kc.Proto != "http" || !kc.MessageEncryption || kc.Port != DefaultHTTPPort {
		t.Errorf("http: %+v", kc)
	}
	if kc.SPN != "HTTP/alias.corp.example.com" {
		t.Errorf("SPN override ignored: %s", kc.SPN)
	}

	if _, err := transportFor(Config{Auth: "basic"}); err == nil {
		t.Error("unknown auth method accepted")
	}
}

func TestKerberosHint(t *testing.T) {
	err := kerberosHint(errors.New("KRB Error: (37) KRB_AP_ERR_SKEW Clock skew too great"))
	if !strings.Contains(err.Error(), "within 5 minutes") {
		t.Errorf("no hint: %v", err)
	}
	base := errors.New("KDC_ERR_S_PRINCIPAL_UNKNOWN")
	if !errors.Is(kerberosHint(base), base) {
		t.Error("hint must wrap the original error")
	}
	other := errors.New("connection refused")
	if kerberosHint(other) != other {
		t.Error("unrelated errors must pass through unchanged")
	}
}
