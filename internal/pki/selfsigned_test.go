package pki

import (
	"crypto/tls"
	"os"
	"testing"
	"time"
)

func TestEnsureSelfSigned(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	cf, kf, err := EnsureSelfSigned(dir, []string{"pw.example.com", "127.0.0.1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	fc, err := NewFileCertificate(cf, kf)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := fc.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if leaf.VerifyHostname("pw.example.com") != nil || leaf.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("certificate does not cover its hosts")
	}
	// Same hosts: kept. New host: replaced. Near expiry: replaced.
	pin := SPKIPin(leaf)
	EnsureSelfSigned(dir, []string{"pw.example.com"}, now)
	if l2, _ := fc.Leaf(); SPKIPin(l2) != pin {
		t.Fatal("certificate was regenerated although still valid")
	}
	time.Sleep(10 * time.Millisecond)
	if _, _, err := EnsureSelfSigned(dir, []string{"other.example.com"}, now); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(cf, now.Add(time.Hour), now.Add(time.Hour))
	if l3, _ := fc.Leaf(); l3.VerifyHostname("other.example.com") != nil {
		t.Fatal("changed files were not reloaded")
	}
	cf, kf, _ = EnsureSelfSigned(dir, []string{"other.example.com"}, now.Add(SelfSignedValidity-time.Hour))
	if c, err := tls.LoadX509KeyPair(cf, kf); err != nil || c.Leaf == nil && len(c.Certificate) == 0 {
		t.Fatal("renewal produced no usable certificate")
	}
}

// certbot keeps live/<name>/fullchain.pem as a symlink into archive/ and
// repoints it on renewal; the served certificate must follow without a restart.
func TestFileCertificateFollowsSymlinkRotation(t *testing.T) {
	root := t.TempDir()
	mk := func(name, host string) (cert, key string) {
		d := t.TempDir()
		c, k, err := EnsureSelfSigned(d, []string{host}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	c1, k1 := mk("a", "one.example.com")
	c2, k2 := mk("b", "two.example.com")
	liveCert, liveKey := root+"/fullchain.pem", root+"/privkey.pem"
	if err := os.Symlink(c1, liveCert); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(k1, liveKey); err != nil {
		t.Fatal(err)
	}
	fc, err := NewFileCertificate(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := fc.Leaf(); l.VerifyHostname("one.example.com") != nil {
		t.Fatal("first certificate not served")
	}
	for _, p := range [][2]string{{liveCert, c2}, {liveKey, k2}} { // repoint, as renewal does
		os.Remove(p[0])
		if err := os.Symlink(p[1], p[0]); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := fc.Leaf(); l.VerifyHostname("two.example.com") != nil {
		t.Fatal("rotated certificate not picked up")
	}
}
