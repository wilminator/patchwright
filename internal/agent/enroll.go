package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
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
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/version"
)

// EnrollOptions are the inputs to Enroll, normally from the install command.
type EnrollOptions struct {
	// Servers are the gateway addresses (host:port or srv:<domain>),
	// primary first. Enroll uses the first one that answers, with srv
	// entries replaced by their SRV targets; the list itself (srv entries
	// unexpanded) goes into agent.json.
	Servers []string
	// Server is a single address, kept for callers that predate Servers.
	// It is used only when Servers is empty.
	Server        string
	Token         string // one-time enrollment token
	CAFingerprint string // "SHA256:<hex>" pin of the Patchwright CA
	Dir           string // where to write the identity files
	Proxy         string // Config.Proxy value: "", "env" or http://host:port
	// Resolver looks up "srv:<domain>" entries in Servers; nil means
	// net.DefaultResolver.
	Resolver Resolver
}

// ErrReenrollRequired means the gateway will never accept this identity
// again (revoked, removed, unknown, or its certificate expired longer ago
// than the gateway's grace window). Retrying cannot help; the host needs a
// fresh `patchwright-agent install --force` with a new enrollment token.
var ErrReenrollRequired = errors.New("re-enroll required: the gateway no longer accepts this agent's identity; run `patchwright-agent install --force` with a new enrollment token")

// gatewayError is a non-2xx HTTP answer from the gateway. Getting one means
// we reached a real gateway, which matters for fallback: a transport error
// is worth retrying on the next address, a refusal is not.
type gatewayError struct {
	Status int
	Msg    string
	Code   string
}

func (e *gatewayError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("gateway: %s (HTTP %d)", e.Msg, e.Status)
	}
	return fmt.Sprintf("gateway: HTTP %d", e.Status)
}

// Is makes errors.Is(err, ErrReenrollRequired) true for the gateway's
// "reenroll_required" refusals.
func (e *gatewayError) Is(target error) bool {
	return target == ErrReenrollRequired && e.Code == agentproto.CodeReenrollRequired
}

// eachServer calls fn with each address in order until one returns nil or
// a gatewayError (an answer from a real gateway, good or bad), and returns
// that result. Transport errors move on to the next address; if all fail,
// the errors are joined so the log shows why each one failed.
func eachServer(servers []string, fn func(addr string) error) error {
	var errs []error
	for _, addr := range servers {
		err := fn(addr)
		var ge *gatewayError
		if err == nil || errors.As(err, &ge) {
			return err
		}
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))
	}
	if len(errs) == 0 {
		return errors.New("no gateway address configured")
	}
	return errors.Join(errs...)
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
	servers := opts.Servers
	if len(servers) == 0 && opts.Server != "" {
		servers = []string{opts.Server}
	}
	if len(servers) == 0 || opts.Token == "" {
		return nil, errors.New("server and token are required")
	}
	if err := agentproto.ValidateServers(servers); err != nil {
		return nil, err
	}
	if _, err := ParseProxy(opts.Proxy); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	keyPEM, csrPEM, err := pki.NewKeyAndCSR(hostname)
	if err != nil {
		return nil, err
	}
	disc := newDiscovery(opts.Resolver, nil)
	cands := disc.expand(ctx, servers, "", "")
	if len(cands) == 0 {
		return nil, fmt.Errorf("enroll: DNS discovery found no gateway for %s (check the _%s._%s SRV records): %w",
			strings.Join(servers, ", "), agentproto.SRVService, agentproto.SRVProto, disc.lookupErrors())
	}
	var resp agentproto.EnrollResponse
	var used candidate
	err = eachServer(addrsOf(cands), func(addr string) error {
		used = cands[slices.IndexFunc(cands, func(c candidate) bool { return c.addr == addr })]
		return postJSON(ctx, pinnedTLS(addr, nil, fp), opts.Proxy, addr, agentproto.PathEnroll, agentproto.EnrollRequest{
			Token: opts.Token, Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Version: version.Version, CSRPEM: string(csrPEM),
		}, &resp)
	})
	if err != nil {
		var ge *gatewayError
		if lerr := disc.lookupErrors(); lerr != nil && !errors.As(err, &ge) {
			err = errors.Join(err, lerr)
		}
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

	cfg := &Config{Servers: servers, LastGood: used.addr, LastGoodVia: used.via, Proxy: opts.Proxy, AgentID: resp.AgentID, CAFingerprint: fp, Dir: opts.Dir}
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

// Renew asks the gateway for a fresh certificate for the same key and
// writes it to agent.crt. It tries the configured addresses in preference
// order (last good first).
//
//   - While the certificate is still valid it proves identity with mTLS
//     (POST /agent/v1/renew).
//   - Once it has expired, TLS itself rejects it, so the agent uses the
//     expired-certificate path instead (see renewExpired), which the
//     gateway accepts within its grace window.
//
// It returns an error wrapping ErrReenrollRequired when the gateway says
// this identity is finished.
//
// "srv:<domain>" entries are looked up with the system resolver.
func Renew(ctx context.Context, cfg *Config) error {
	d := newDiscovery(nil, nil)
	return renew(ctx, cfg, addrsOf(d.expand(ctx, cfg.Servers, cfg.LastGood, cfg.LastGoodVia)))
}

// renew is Renew over an already expanded address list.
func renew(ctx context.Context, cfg *Config, addrs []string) error {
	na, err := cfg.certNotAfter()
	if err != nil {
		return err
	}
	expired := time.Now().After(na)
	return eachServer(addrs, func(addr string) error {
		if expired {
			return renewExpired(ctx, cfg, addr)
		}
		return renewValid(ctx, cfg, addr)
	})
}

func renewValid(ctx context.Context, cfg *Config, addr string) error {
	tlsCfg, ca, err := cfg.clientTLS(addr)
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
	if err := postJSON(ctx, tlsCfg, cfg.Proxy, addr, agentproto.PathRenew,
		agentproto.RenewRequest{CSRPEM: string(csrPEM)}, &resp); err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	if err := checkIssued([]byte(resp.CertPEM), ca, cfg.AgentID); err != nil {
		return err
	}
	return writeFileAtomic(cfg.Path(CertFile), []byte(resp.CertPEM), 0o644)
}

// renewExpired renews a certificate that has already expired. The TLS
// connection carries no client certificate (an expired one would fail the
// handshake); instead the agent
//
//  1. asks for a nonce (a random challenge signed by the gateway, valid
//     for a few minutes),
//  2. signs nonce+CSR with its private key and sends that together with
//     its expired certificate.
//
// The gateway checks that the certificate is one it issued, is the
// newest one for that agent, expired less than the grace window ago, that
// the agent is not revoked, and that the signature was made with the
// certificate's key. See gateway.handleRenewExpired.
func renewExpired(ctx context.Context, cfg *Config, addr string) error {
	_, ca, err := cfg.clientTLS(addr)
	if err != nil {
		return err
	}
	tlsCfg := pinnedTLS(addr, ca, "") // no client certificate
	keyPEM, err := os.ReadFile(cfg.Path(KeyFile))
	if err != nil {
		return err
	}
	key, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		return err
	}
	certPEM, err := os.ReadFile(cfg.Path(CertFile))
	if err != nil {
		return err
	}
	csrPEM, err := pki.CSRForKey(keyPEM, cfg.AgentID)
	if err != nil {
		return err
	}
	var ch agentproto.RenewChallenge
	if err := postJSON(ctx, tlsCfg, cfg.Proxy, addr, agentproto.PathRenewChallenge, struct{}{}, &ch); err != nil {
		return fmt.Errorf("renew expired certificate: %w", err)
	}
	digest := sha256.Sum256(agentproto.RenewExpiredSigningInput(ch.Nonce, string(csrPEM)))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return err
	}
	var resp agentproto.EnrollResponse
	if err := postJSON(ctx, tlsCfg, cfg.Proxy, addr, agentproto.PathRenewExpired, agentproto.RenewExpiredRequest{
		CertPEM: string(certPEM), CSRPEM: string(csrPEM), Nonce: ch.Nonce, Signature: sig,
	}, &resp); err != nil {
		return fmt.Errorf("renew expired certificate: %w", err)
	}
	if err := checkIssued([]byte(resp.CertPEM), ca, cfg.AgentID); err != nil {
		return err
	}
	return writeFileAtomic(cfg.Path(CertFile), []byte(resp.CertPEM), 0o644)
}

// certNotAfter returns the expiry of the current client certificate.
func (c *Config) certNotAfter() (time.Time, error) {
	cert, err := c.cert()
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

func (c *Config) cert() (*x509.Certificate, error) {
	b, err := os.ReadFile(c.Path(CertFile))
	if err != nil {
		return nil, err
	}
	return pki.ParseCertPEM(b)
}

// renewBefore is how long before expiry the agent renews: a third of the
// certificate's lifetime, capped at pki.RenewBefore (30 days). The
// fraction matters when an admin configures short-lived certificates
// (say 7 days); a fixed 30 days would then mean "renew on every connect".
func renewBefore(cert *x509.Certificate) time.Duration {
	return min(cert.NotAfter.Sub(cert.NotBefore)/3, pki.RenewBefore)
}

// addrsOf returns the addresses of cands.
func addrsOf(cands []candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.addr
	}
	return out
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

// clientTLS builds the mTLS config for connecting to addr: our
// certificate, and a server check against the stored CA.
func (c *Config) clientTLS(addr string) (*tls.Config, *x509.Certificate, error) {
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
	t := pinnedTLS(addr, ca, "")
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

// postJSON POSTs in as JSON to https://addr+path and decodes the answer
// into out. The connection goes through dialTLS, so it uses the agent's
// proxy setting and exactly the TLS config given (Go's own proxy handling
// is deliberately not used: see Config.Proxy). A non-200 answer is
// returned as a *gatewayError.
func postJSON(ctx context.Context, tlsCfg *tls.Config, proxy, addr, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	tc := tlsCfg.Clone()
	tc.NextProtos = []string{"http/1.1"}
	tr := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: false,
		DialTLSContext: func(ctx context.Context, _, a string) (net.Conn, error) {
			return dialTLS(ctx, proxy, a, tc)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 30 * time.Second, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, bytes.NewReader(body))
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
		ge := &gatewayError{Status: resp.StatusCode}
		var e agentproto.ErrorResponse
		if json.Unmarshal(b, &e) == nil {
			ge.Msg, ge.Code = e.Error, e.Code
		}
		return ge
	}
	return json.Unmarshal(b, out)
}
