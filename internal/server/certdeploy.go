package server

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pki"
)

// certDeploy lets a CA's own deployment tool (certbot, win-acme, a vendor
// agent, a pipeline) install the web UI certificate with one HTTPS call and
// no restart:
//
//	POST /api/v1/tls/certificate   {"certificate_pem": "...", "private_key_pem": "..."}
//	GET  /api/v1/tls/certificate   what is being served now
//
// It authenticates with the deploy token (Authorization: Bearer ...), not
// with a user session, and is off unless a token is configured.
type certDeploy struct {
	cfg   *config.Config
	cert  *pki.FileCertificate
	audit func(*http.Request, string, any)
}

func (c *certDeploy) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/tls/certificate", c.status)
	mux.HandleFunc("POST /api/v1/tls/certificate", c.install)
}

func (c *certDeploy) authorized(w http.ResponseWriter, r *http.Request) bool {
	if c.cfg.CertDeployToken == "" {
		auth.WriteError(w, http.StatusNotFound, "not_found", "certificate deployment is not enabled (set patchwright_cert_deploy_token)")
		return false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(c.cfg.CertDeployToken)) != 1 || got == r.Header.Get("Authorization") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="patchwright-cert-deploy"`)
		auth.WriteError(w, http.StatusUnauthorized, "unauthorized", "missing or wrong deploy token")
		return false
	}
	return true
}

type certInfo struct {
	Subject   string    `json:"subject"`
	Names     []string  `json:"names"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Issuer    string    `json:"issuer"`
	Source    string    `json:"source"` // "installed", "files" or "self-signed"
}

func (c *certDeploy) describe(leaf *x509.Certificate) certInfo {
	src := "self-signed"
	switch {
	case c.cfg.TLSCertFile != "":
		src = "files"
	case fileExists(filepath.Join(c.cfg.TLSDir, "imported.crt")):
		src = "installed"
	}
	return certInfo{Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		Names:     append(append([]string{}, leaf.DNSNames...), ipStrings(leaf)...),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Source: src}
}

func ipStrings(c *x509.Certificate) []string {
	var out []string
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func (c *certDeploy) status(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(w, r) {
		return
	}
	leaf, err := c.cert.Leaf()
	if err != nil {
		auth.WriteError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSONStatus(w, http.StatusOK, c.describe(leaf))
}

func (c *certDeploy) install(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(w, r) {
		return
	}
	if c.cfg.TLSCertFile != "" {
		auth.WriteError(w, http.StatusConflict, "conflict",
			"the certificate comes from PATCHWRIGHT_TLS_CERT_FILE; replace those files instead, or unset the variable to use this endpoint")
		return
	}
	var in struct {
		CertificatePEM string `json:"certificate_pem"`
		PrivateKeyPEM  string `json:"private_key_pem"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&in); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "body must be JSON with certificate_pem and private_key_pem")
		return
	}
	leaf, err := c.validate(in.CertificatePEM, in.PrivateKeyPEM, time.Now())
	if err != nil {
		auth.WriteError(w, http.StatusUnprocessableEntity, "invalid_certificate", err.Error())
		return
	}
	cf, kf := importedPair(c.cfg)
	if err := writePairAtomic(cf, kf, in.CertificatePEM, in.PrivateKeyPEM); err != nil {
		auth.WriteError(w, http.StatusInternalServerError, "internal", "store certificate: "+err.Error())
		return
	}
	if err := c.cert.SetFiles(cf, kf); err != nil {
		auth.WriteError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	if c.audit != nil {
		c.audit(r, "tls.certificate_deploy", map[string]any{"subject": leaf.Subject.String(), "not_after": leaf.NotAfter})
	}
	writeJSONStatus(w, http.StatusOK, c.describe(leaf))
}

// validate checks that the PEM pair belongs together, is currently valid and
// covers the host users browse to, and returns the leaf certificate.
func (c *certDeploy) validate(certPEM, keyPEM string, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("certificate and private key do not match or are not PEM: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate is not valid now (valid %s to %s)", leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	if u, err := url.Parse(c.cfg.PublicURL); err == nil && u.Hostname() != "" {
		if err := leaf.VerifyHostname(u.Hostname()); err != nil {
			return nil, fmt.Errorf("certificate does not cover %s (the host of PATCHWRIGHT_PUBLIC_URL): %w", u.Hostname(), err)
		}
	}
	return leaf, nil
}

// writePairAtomic writes the key, then the certificate, each through a
// temporary file and a rename.
func writePairAtomic(certFile, keyFile, certPEM, keyPEM string) error {
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		path, data string
		mode       os.FileMode
	}{{keyFile, keyPEM, 0o600}, {certFile, certPEM, 0o644}} {
		tmp := f.path + ".new"
		if err := os.WriteFile(tmp, []byte(f.data), f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, f.path); err != nil {
			return err
		}
	}
	return nil
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func auditEntry(r *http.Request, action string, details any) model.AuditEntry {
	b, _ := json.Marshal(details)
	return model.AuditEntry{Actor: "cert-deploy", Action: action, Target: "web-tls", Details: b}
}
