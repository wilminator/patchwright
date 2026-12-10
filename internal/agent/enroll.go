package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/version"
)

// EnrollOptions are the inputs to Enroll, normally from the install command.
type EnrollOptions struct {
	Server        string // gateway host:port
	Token         string // one-time enrollment token
	CAFingerprint string // "SHA256:<hex>" pin of the Patchwright CA
	Dir           string // where to write the identity files
}

// Enroll trades a one-time token for a client certificate and writes
// agent.json, agent.key, agent.crt and ca.crt into opts.Dir.
//
// Trust on first contact comes from the fingerprint: the agent has never
// seen the gateway before, so it accepts the TLS connection only if the
// presented chain contains a CA whose SHA-256 matches the pin AND the
// gateway's certificate is signed by that CA.
func Enroll(ctx context.Context, opts EnrollOptions) (*Config, error) {
	fp, err := pki.NormalizeFingerprint(opts.CAFingerprint)
	if err != nil {
		return nil, err
	}
	if opts.Server == "" || opts.Token == "" {
		return nil, errors.New("server and token are required")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	keyPEM, csrPEM, err := pki.NewKeyAndCSR(hostname)
	if err != nil {
		return nil, err
	}
	tlsCfg := pinnedTLS(opts.Server, nil, fp)
	var resp agentproto.EnrollResponse
	err = postJSON(ctx, tlsCfg, "https://"+opts.Server+agentproto.PathEnroll, agentproto.EnrollRequest{
		Token: opts.Token, Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: version.Version, CSRPEM: string(csrPEM),
	}, &resp)
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}

	// Double-check what we got back before trusting it with anything.
	ca, err := pki.ParseCertPEM([]byte(resp.CAPEM))
	if err != nil || !pki.MatchFingerprint(ca, fp) {
		return nil, errors.New("enroll: gateway returned a CA that does not match the pinned fingerprint")
	}
	if err := checkIssued([]byte(resp.CertPEM), ca, resp.AgentID); err != nil {
		return nil, err
	}

	cfg := &Config{Server: opts.Server, AgentID: resp.AgentID, CAFingerprint: fp, Dir: opts.Dir}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{KeyFile, keyPEM, 0o600},
		{CertFile, []byte(resp.CertPEM), 0o644},
		{CAFile, []byte(resp.CAPEM), 0o644},
	} {
		if err := writeFileAtomic(cfg.Path(f.name), f.data, f.mode); err != nil {
			return nil, err
		}
	}
	if err := cfg.Save(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Renew asks the gateway for a fresh certificate for the same key, proving
// identity with the current certificate. Call it before the cert expires;
// once it has expired the agent must be re-enrolled with a new token.
func Renew(ctx context.Context, cfg *Config) error {
	tlsCfg, ca, err := cfg.clientTLS()
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(cfg.Path(KeyFile))
	if err != nil {
		return err
	}
	csrPEM, err := pki.CSRForKey(keyPEM, cfg.AgentID)
	if err != nil {
		return err
	}
	var resp agentproto.EnrollResponse
	if err := postJSON(ctx, tlsCfg, "https://"+cfg.Server+agentproto.PathRenew,
		agentproto.RenewRequest{CSRPEM: string(csrPEM)}, &resp); err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	if err := checkIssued([]byte(resp.CertPEM), ca, cfg.AgentID); err != nil {
		return err
	}
	return writeFileAtomic(cfg.Path(CertFile), []byte(resp.CertPEM), 0o644)
}

// certNotAfter returns the expiry of the current client certificate.
func (c *Config) certNotAfter() (time.Time, error) {
	b, err := os.ReadFile(c.Path(CertFile))
	if err != nil {
		return time.Time{}, err
	}
	cert, err := pki.ParseCertPEM(b)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

func checkIssued(certPEM []byte, ca *x509.Certificate, agentID string) error {
	cert, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("issued certificate does not verify: %w", err)
	}
	if agentID == "" || cert.Subject.CommonName != agentID {
		return fmt.Errorf("issued certificate CN %q does not match agent id %q", cert.Subject.CommonName, agentID)
	}
	return nil
}

// clientTLS builds the mTLS config for an enrolled agent: our certificate,
// and a server check against the stored CA.
func (c *Config) clientTLS() (*tls.Config, *x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(c.Path(CertFile), c.Path(KeyFile))
	if err != nil {
		return nil, nil, err
	}
	caPEM, err := os.ReadFile(c.Path(CAFile))
	if err != nil {
		return nil, nil, err
	}
	ca, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return nil, nil, err
	}
	t := pinnedTLS(c.Server, ca, "")
	t.Certificates = []tls.Certificate{pair}
	return t, ca, nil
}

// pinnedTLS returns a client TLS config that trusts exactly one CA: either
// ca, or (during enrollment, when we have no CA yet) the CA in the server's
// presented chain whose fingerprint equals fp.
//
// We skip Go's default verification (InsecureSkipVerify) only to replace it
// with our own in VerifyConnection, which is stricter in one way (a single
// private root instead of the OS trust store) and looser in another: it does
// not check the hostname. That is intentional. The only certificates our CA
// issues with the ServerAuth usage are gateway certificates, so "chains to
// our CA with ServerAuth" already proves we reached a Patchwright gateway,
// and agents keep working when the gateway is reached through NAT, a new
// DNS name or a load balancer that the certificate does not list.
func pinnedTLS(server string, ca *x509.Certificate, fp string) *tls.Config {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = server
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         host, // SNI only; see above
		InsecureSkipVerify: true, //nolint:gosec // replaced by VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("gateway sent no certificate")
			}
			root := ca
			if root == nil {
				for _, c := range cs.PeerCertificates[1:] {
					if c.IsCA && pki.MatchFingerprint(c, fp) {
						root = c
						break
					}
				}
				if root == nil {
					return errors.New("gateway CA does not match --ca-fingerprint")
				}
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots:     roots,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return fmt.Errorf("gateway certificate not signed by pinned CA: %w", err)
			}
			return nil
		},
	}
}

func postJSON(ctx context.Context, tlsCfg *tls.Config, url string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	tc := tlsCfg.Clone()
	tc.NextProtos = []string{"http/1.1"}
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, ForceAttemptHTTP2: false},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e agentproto.ErrorResponse
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return fmt.Errorf("gateway: %s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("gateway: HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(b, out)
}
