package winrmhttps

import (
	"context"
	"crypto/sha1" //nolint:gosec // SHA-1 is how Windows names certificates (thumbprint), not a security check
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"time"
)

// TLSProbe is what Patchwright itself sees when it opens a TLS connection
// to the listener: the certificate the server presents, and whether Go's
// verifier (the one the WinRM transport uses) accepts it.
//
// It answers questions the script on the server cannot: is the port
// reachable through every firewall on the way, does Patchwright trust the
// issuing CA (its own trust store, not the server's), and does the name
// Patchwright uses match the certificate.
type TLSProbe struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Reachable bool   `json:"reachable"`
	Error     string `json:"error"` // connect/handshake failure

	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	DNSNames    []string  `json:"dns_names"`
	IPAddresses []string  `json:"ip_addresses"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	SelfSigned  bool      `json:"self_signed"`
	// Thumbprint is the SHA-1 hash Windows shows, to compare with the
	// listener's CertificateThumbprint; SHA256 is for everything else.
	Thumbprint string `json:"thumbprint"`
	SHA256     string `json:"sha256"`

	// Trusted: the chain ends at a root in Patchwright's trust store
	// (system roots plus SSL_CERT_FILE / SSL_CERT_DIR).
	Trusted    bool   `json:"trusted"`
	TrustError string `json:"trust_error"`
	// NameMatch: the certificate covers Address. Go checks only the
	// subject alternative names, never the CN.
	NameMatch bool   `json:"name_match"`
	NameError string `json:"name_error"`
	// Expired is true outside NotBefore..NotAfter.
	Expired bool `json:"expired"`
}

// OK reports whether the WinRM transport would accept this certificate
// with verification on.
func (p TLSProbe) OK() bool { return p.Reachable && p.Trusted && p.NameMatch && !p.Expired }

// probeTLS connects to address:port and inspects the certificate. roots nil
// means the system pool, as the WinRM transport uses.
func probeTLS(ctx context.Context, address string, port int, roots *x509.CertPool, now time.Time) TLSProbe {
	p := TLSProbe{Address: address, Port: port}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		// Verification is done below, step by step, so that the result
		// can say which part failed instead of one opaque error.
		Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // see comment
	}
	if net.ParseIP(address) == nil {
		d.Config.ServerName = address
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		p.Error = err.Error()
		if strings.Contains(p.Error, "protocol version") {
			p.Error += " (the server offers only TLS 1.0/1.1; enable TLS 1.2, which 2012 R2 supports)"
		}
		return p
	}
	defer conn.Close()
	p.Reachable = true
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		p.Error = "the server presented no certificate"
		return p
	}
	leaf := state.PeerCertificates[0]
	p.Subject = leaf.Subject.String()
	p.Issuer = leaf.Issuer.String()
	p.DNSNames = leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		p.IPAddresses = append(p.IPAddresses, ip.String())
	}
	p.NotBefore, p.NotAfter = leaf.NotBefore, leaf.NotAfter
	p.SelfSigned = leaf.Subject.String() == leaf.Issuer.String() && leaf.CheckSignatureFrom(leaf) == nil
	s1 := sha1.Sum(leaf.Raw) //nolint:gosec // thumbprint, see import
	p.Thumbprint = strings.ToUpper(hex.EncodeToString(s1[:]))
	s256 := sha256.Sum256(leaf.Raw)
	p.SHA256 = hex.EncodeToString(s256[:])
	p.Expired = now.Before(leaf.NotBefore) || now.After(leaf.NotAfter)

	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if verr == nil {
		p.Trusted = true
	} else {
		p.TrustError = verr.Error()
	}
	if err := leaf.VerifyHostname(address); err == nil {
		p.NameMatch = true
	} else {
		p.NameError = err.Error()
		if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
			p.NameError += " (the certificate has no subject alternative names; Go ignores the CN)"
		}
	}
	return p
}
