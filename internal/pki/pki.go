// Package pki is Patchwright's small internal certificate authority.
//
// Why our own CA instead of a public one? Agent certificates identify
// machines to *our* gateway only; nobody else needs to trust them. A private
// CA lets the gateway issue and renew them automatically during enrollment,
// with no external service. Agents trust the gateway by pinning the CA's
// fingerprint, which the admin passes at install time
// (`--ca-fingerprint SHA256:...`), so a man-in-the-middle cannot substitute
// its own CA on first contact.
//
// Keys are ECDSA P-256: small, fast, supported by every TLS stack we care
// about, and the Go standard library has a constant-time implementation.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// Default lifetimes. Agent certificates are short-lived (90 days) and renewed
// automatically, so a leaked key is only useful for a limited time and we
// never need a revocation list for routine rotation.
const (
	CAValidity     = 10 * 365 * 24 * time.Hour
	AgentValidity  = 90 * 24 * time.Hour
	ServerValidity = 365 * 24 * time.Hour
	// RenewBefore is how long before expiry an agent asks for a new cert.
	RenewBefore = 30 * 24 * time.Hour
)

// CA holds the CA certificate and its private key.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewCA creates a fresh self-signed CA.
func NewCA(commonName string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Patchwright"}},
		NotBefore:             now.Add(-5 * time.Minute), // tolerate small clock skew
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // this CA signs leaves only, never sub-CAs
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// LoadCA parses a CA from PEM-encoded certificate and private key.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("pki: certificate is not a CA")
	}
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("pki: CA key does not match certificate")
	}
	return &CA{Cert: cert, Key: key}, nil
}

// CertPEM returns the CA certificate in PEM form (safe to publish).
func (ca *CA) CertPEM() []byte { return EncodeCertPEM(ca.Cert.Raw) }

// KeyPEM returns the CA private key in PEM form. Store it encrypted (the
// vault) or in a file readable only by the server.
func (ca *CA) KeyPEM() ([]byte, error) { return EncodeKeyPEM(ca.Key) }

// Fingerprint is the CA certificate's pin, "SHA256:<hex>".
func (ca *CA) Fingerprint() string { return Fingerprint(ca.Cert) }

// Pool returns a cert pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// SignAgentCSR verifies the CSR's self-signature and issues a client
// certificate whose CommonName is agentID. Whatever subject the agent put in
// its CSR is ignored: the gateway, not the agent, decides who it is.
func (ca *CA) SignAgentCSR(csrPEM []byte, agentID string, validity time.Duration) (*x509.Certificate, error) {
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	if validity <= 0 {
		validity = AgentValidity
	}
	return ca.sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: agentID, Organization: []string{"Patchwright Agent"}},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, csr.PublicKey, validity)
}

// IssueServerCert creates a TLS server certificate for the gateway, valid
// for the given DNS names and IP addresses. The returned tls.Certificate
// carries the CA cert as the second chain element on purpose: an enrolling
// agent has no CA yet and pins it by fingerprint, so it needs to see it.
func (ca *CA) IssueServerCert(hosts []string, validity time.Duration) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	if validity <= 0 {
		validity = ServerValidity
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "patchwright-gateway", Organization: []string{"Patchwright"}},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	cert, err := ca.sign(tmpl, &key.PublicKey, validity)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{cert.Raw, ca.Cert.Raw},
		PrivateKey:  key,
		Leaf:        cert,
	}, nil
}

func (ca *CA) sign(tmpl *x509.Certificate, pub any, validity time.Duration) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl.SerialNumber = serial
	tmpl.NotBefore = now.Add(-5 * time.Minute)
	tmpl.NotAfter = now.Add(validity)
	if tmpl.NotAfter.After(ca.Cert.NotAfter) {
		tmpl.NotAfter = ca.Cert.NotAfter // a leaf cannot outlive its CA
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ParseCSR decodes a PEM CSR and checks that it is self-signed with an
// ECDSA key, i.e. that the requester really holds the private key.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("pki: no CERTIFICATE REQUEST in PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: bad CSR signature: %w", err)
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		return nil, errors.New("pki: CSR key must be ECDSA")
	}
	return csr, nil
}

// NewKeyAndCSR generates the agent's private key and a CSR for it. The key
// never leaves the agent machine; only the CSR (public key + signature) is
// sent to the gateway.
func NewKeyAndCSR(commonName string) (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = EncodeKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return keyPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// CSRForKey builds a new CSR for an existing key (used on renewal when we
// keep the key) — kept separate so callers can choose to rotate keys.
func CSRForKey(keyPEM []byte, commonName string) ([]byte, error) {
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Fingerprint returns "SHA256:" + lowercase hex of the DER certificate. Hex
// (not base64) so it can be compared with
// `openssl x509 -noout -fingerprint -sha256` output after removing colons.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// NormalizeFingerprint accepts the forms an admin is likely to paste
// ("SHA256:AB:CD...", "sha256 Fingerprint=AB:CD...", bare hex) and returns
// the canonical "SHA256:<lowercase hex>" or an error.
func NormalizeFingerprint(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndex(s, "="); i >= 0 { // openssl: "sha256 Fingerprint=AB:CD..."
		s = s[i+1:]
	}
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.ReplaceAll(s, ":", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("pki: %q is not a SHA-256 fingerprint", s)
	}
	return "SHA256:" + s, nil
}

// MatchFingerprint reports whether cert has the (possibly non-canonical)
// fingerprint want.
func MatchFingerprint(cert *x509.Certificate, want string) bool {
	n, err := NormalizeFingerprint(want)
	return err == nil && n == Fingerprint(cert)
}

// EncodeCertPEM wraps DER bytes in a CERTIFICATE PEM block.
func EncodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// EncodeKeyPEM encodes an ECDSA key as PKCS#8 ("PRIVATE KEY").
func EncodeKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseCertPEM parses the first CERTIFICATE block.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return nil, errors.New("pki: no CERTIFICATE in PEM")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// ParseKeyPEM parses a PKCS#8 or SEC1 ECDSA private key.
func ParseKeyPEM(b []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("pki: no key in PEM")
	}
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("pki: key is not ECDSA")
		}
		return ec, nil
	}
	return nil, fmt.Errorf("pki: unexpected PEM type %q", block.Type)
}

func randomSerial() (*big.Int, error) {
	// 128 random bits, as recommended by the CA/Browser Forum baseline.
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}
