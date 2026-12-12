package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SelfSignedValidity is how long a generated web certificate lasts. It is
// replaced automatically when less than SelfSignedRenewBefore remains.
const (
	SelfSignedValidity    = 825 * 24 * time.Hour
	SelfSignedRenewBefore = 30 * 24 * time.Hour
)

// SPKIPin returns the "sha256//base64" public-key pin that curl's
// --pinnedpubkey option accepts, for the certificate's public key.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// EnsureSelfSigned makes sure dir holds tls.crt and tls.key: a self-signed
// certificate valid for hosts (DNS names and IP addresses). Existing files
// are kept while they cover every host and have SelfSignedRenewBefore left;
// otherwise a new pair replaces them. It returns the certificate paths.
func EnsureSelfSigned(dir string, hosts []string, now time.Time) (certFile, keyFile string, err error) {
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil &&
			now.Add(SelfSignedRenewBefore).Before(leaf.NotAfter) && coversHosts(leaf, hosts) {
			return certFile, keyFile, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create TLS directory: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Patchwright web UI", Organization: []string{"Patchwright (self-signed)"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(SelfSignedValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyPEM, err := EncodeKeyPEM(key)
	if err != nil {
		return "", "", err
	}
	// Key first, so a crash never leaves a certificate without its key.
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certFile, EncodeCertPEM(der), 0o644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func coversHosts(c *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		if c.VerifyHostname(h) != nil {
			return false
		}
	}
	return true
}

// FileCertificate serves the certificate in a PEM pair and reloads it when
// either file changes, so renewing a certificate needs no restart.
type FileCertificate struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modCert time.Time
	modKey  time.Time
}

// NewFileCertificate loads the pair once, so a bad pair fails at start-up.
func NewFileCertificate(certFile, keyFile string) (*FileCertificate, error) {
	f := &FileCertificate{certFile: certFile, keyFile: keyFile}
	if _, err := f.GetCertificate(nil); err != nil {
		return nil, err
	}
	return f, nil
}

// GetCertificate is a tls.Config.GetCertificate callback.
func (f *FileCertificate) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cs, err1 := os.Stat(f.certFile)
	ks, err2 := os.Stat(f.keyFile)
	if err1 == nil && err2 == nil && f.cert != nil && cs.ModTime().Equal(f.modCert) && ks.ModTime().Equal(f.modKey) {
		return f.cert, nil
	}
	c, err := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	if err != nil {
		if f.cert != nil { // keep serving the last good pair
			return f.cert, nil
		}
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	if err1 == nil && err2 == nil {
		f.modCert, f.modKey = cs.ModTime(), ks.ModTime()
	}
	f.cert = &c
	return f.cert, nil
}

// Leaf returns the parsed first certificate currently served.
func (f *FileCertificate) Leaf() (*x509.Certificate, error) {
	c, err := f.GetCertificate(nil)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(c.Certificate[0])
}

// SetFiles switches to another PEM pair. The pair is loaded first, so a bad
// pair leaves the current certificate in place.
func (f *FileCertificate) SetFiles(certFile, keyFile string) error {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	cs, err1 := os.Stat(certFile)
	ks, err2 := os.Stat(keyFile)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.certFile, f.keyFile = certFile, keyFile
	f.cert = &c
	if err1 == nil && err2 == nil {
		f.modCert, f.modKey = cs.ModTime(), ks.ModTime()
	}
	return nil
}
