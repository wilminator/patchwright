package server

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/wilminator/patchwright/internal/agent/deploy"
	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/pki"
)

// setupWebTLS returns the certificate source for the UI/API listener. The
// UI is HTTPS only: an admin-supplied pair (PATCHWRIGHT_TLS_CERT_FILE and
// _KEY_FILE) is used as is; otherwise a self-signed certificate for the
// public URL's host, localhost and the loopback addresses is created in
// PATCHWRIGHT_TLS_DIR and renewed before it expires.
func setupWebTLS(cfg *config.Config) (*pki.FileCertificate, error) {
	certFile, keyFile := cfg.TLSCertFile, cfg.TLSKeyFile
	if certFile == "" {
		hosts := []string{"localhost", "127.0.0.1", "::1"}
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
			hosts = append([]string{u.Hostname()}, hosts...)
		}
		var err error
		if certFile, keyFile, err = pki.EnsureSelfSigned(cfg.TLSDir, hosts, time.Now()); err != nil {
			return nil, err
		}
	}
	return pki.NewFileCertificate(certFile, keyFile)
}

// webTLSConfig is the tls.Config of the UI/API listener.
func webTLSConfig(c *pki.FileCertificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.GetCertificate, NextProtos: []string{"h2", "http/1.1"}}
}

// webPin returns the pin of the generated self-signed certificate, for
// install scripts to trust it. It is empty when the admin supplied a
// certificate (machines are expected to trust that one) or none exists yet.
func webPin(cfg *config.Config) deploy.TLSPin {
	if cfg.TLSCertFile != "" {
		return deploy.TLSPin{}
	}
	b, err := os.ReadFile(filepath.Join(cfg.TLSDir, "tls.crt"))
	if err != nil {
		return deploy.TLSPin{}
	}
	leaf, err := pki.ParseCertPEM(b)
	if err != nil {
		return deploy.TLSPin{}
	}
	sum := sha256.Sum256(leaf.Raw)
	return deploy.TLSPin{SPKI: pki.SPKIPin(leaf), CertSHA256: hex.EncodeToString(sum[:])}
}
