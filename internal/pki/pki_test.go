package pki

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestCARoundTripAndSign(t *testing.T) {
	ca, err := NewCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := ca.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := LoadCA(ca.CertPEM(), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ca2.Fingerprint() != ca.Fingerprint() {
		t.Fatal("fingerprint changed after reload")
	}

	_, csr, err := NewKeyAndCSR("whatever-the-agent-says")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca2.SignAgentCSR(csr, "agt_123", 0)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "agt_123" {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	if d := time.Until(cert.NotAfter); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Fatalf("validity %v", d)
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	// An agent cert must not be usable as a server cert.
	_, err = cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err == nil {
		t.Fatal("agent cert verified for server auth")
	}

	srv, err := ca.IssueServerCert([]string{"127.0.0.1", "gw.example"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Leaf.VerifyHostname("gw.example"); err != nil {
		t.Fatal(err)
	}
	if len(srv.Certificate) != 2 {
		t.Fatal("server chain should include CA")
	}
}

func TestBadCSR(t *testing.T) {
	ca, _ := NewCA("x")
	if _, err := ca.SignAgentCSR([]byte("nope"), "a", 0); err == nil {
		t.Fatal("want error")
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	ca, _ := NewCA("x")
	fp := ca.Fingerprint()
	hexpart := strings.TrimPrefix(fp, "SHA256:")
	var colon []string
	for i := 0; i < len(hexpart); i += 2 {
		colon = append(colon, strings.ToUpper(hexpart[i:i+2]))
	}
	for _, in := range []string{
		fp,
		hexpart,
		strings.ToUpper(fp),
		"sha256 Fingerprint=" + strings.Join(colon, ":"),
		"SHA256:" + strings.Join(colon, ":"),
	} {
		if !MatchFingerprint(ca.Cert, in) {
			t.Errorf("no match for %q", in)
		}
	}
	if _, err := NormalizeFingerprint("SHA256:abcd"); err == nil {
		t.Error("short fingerprint accepted")
	}
}
