package gateway

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/pki"
)

// maxBody bounds request bodies; a CSR plus a few strings is ~1 KiB.
const maxBody = 64 << 10

func (g *Gateway) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req agentproto.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	if req.Token == "" || req.CSRPEM == "" {
		writeErr(w, http.StatusBadRequest, "token and csr_pem are required")
		return
	}
	agentID, err := newAgentID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Check the CSR before burning the token, so a malformed request from a
	// legitimate installer does not waste it.
	if _, err := pki.ParseCSR([]byte(req.CSRPEM)); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid csr: "+err.Error())
		return
	}
	tok, err := g.cfg.Store.ConsumeEnrollmentToken(r.Context(), HashToken(req.Token), agentID, time.Now())
	if err != nil {
		g.log.Warn("enroll refused", "remote", r.RemoteAddr, "err", err)
		writeErr(w, http.StatusUnauthorized, "invalid, used or expired token")
		return
	}
	cert, err := g.cfg.CA.SignAgentCSR([]byte(req.CSRPEM), agentID, g.cfg.AgentCertValidity)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "sign: "+err.Error())
		return
	}
	now := time.Now()
	rec := AgentRecord{
		ID: agentID, ServerID: tok.ServerID, Hostname: req.Hostname, OS: req.OS, Arch: req.Arch,
		Version: req.Version, CertSerial: cert.SerialNumber.Text(16), CertNotAfter: cert.NotAfter,
		EnrolledAt: now,
	}
	if err := g.cfg.Store.SaveAgent(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "save agent")
		return
	}
	g.log.Info("agent enrolled", "agent", agentID, "hostname", req.Hostname, "server_id", tok.ServerID)
	writeJSON(w, agentproto.EnrollResponse{
		AgentID: agentID,
		CertPEM: string(pki.EncodeCertPEM(cert.Raw)),
		CAPEM:   string(g.cfg.CA.CertPEM()),
	})
}

// handleRenew issues a fresh certificate to an agent that proves, with its
// current certificate, who it is. The agent ID never changes on renewal.
func (g *Gateway) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeErr(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	rec, ok := g.renewableAgent(w, r, agentID, r.TLS.PeerCertificates[0].SerialNumber.Text(16))
	if !ok {
		return
	}
	var req agentproto.RenewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	g.issueRenewal(w, r, rec, []byte(req.CSRPEM), "renewed")
}

// renewableAgent loads the agent record and refuses (writing the reply)
// unknown and revoked agents and revoked certificates. Those refusals carry
// CodeReenrollRequired: the agent stops retrying and exits with a clear
// message, because no amount of retrying will bring the identity back.
// A database error is a 503 instead, which the agent simply retries.
func (g *Gateway) renewableAgent(w http.ResponseWriter, r *http.Request, agentID, serialHex string) (AgentRecord, bool) {
	rec, err := g.cfg.Store.GetAgent(r.Context(), agentID)
	if err != nil && !errors.Is(err, ErrAgentNotFound) {
		g.log.Warn("renew: load agent", "agent", agentID, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "temporarily unavailable")
		return rec, false
	}
	if err != nil || rec.Revoked || g.certRevoked(r.Context(), serialHex) {
		g.log.Warn("renew refused: unknown or revoked agent", "agent", agentID, "remote", r.RemoteAddr)
		writeErrCode(w, http.StatusForbidden, "agent unknown or revoked", agentproto.CodeReenrollRequired)
		return rec, false
	}
	return rec, true
}

// issueRenewal signs csrPEM for rec, records the new serial and replies.
func (g *Gateway) issueRenewal(w http.ResponseWriter, r *http.Request, rec AgentRecord, csrPEM []byte, how string) {
	cert, err := g.cfg.CA.SignAgentCSR(csrPEM, rec.ID, g.cfg.AgentCertValidity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid csr: "+err.Error())
		return
	}
	rec.CertSerial, rec.CertNotAfter = cert.SerialNumber.Text(16), cert.NotAfter
	if err := g.cfg.Store.SaveAgent(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "save agent")
		return
	}
	g.log.Info("agent certificate "+how, "agent", rec.ID, "not_after", cert.NotAfter)
	writeJSON(w, agentproto.EnrollResponse{
		AgentID: rec.ID,
		CertPEM: string(pki.EncodeCertPEM(cert.Raw)),
		CAPEM:   string(g.cfg.CA.CertPEM()),
	})
}

// DefaultExpiredCertGrace is Config.ExpiredCertGrace's default.
const DefaultExpiredCertGrace = 180 * 24 * time.Hour

// handleRenewChallenge hands out a nonce for handleRenewExpired. It needs
// no authentication: a nonce on its own grants nothing.
func (g *Gateway) handleRenewChallenge(w http.ResponseWriter, _ *http.Request) {
	n, err := g.newNonce(time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, agentproto.RenewChallenge{Nonce: n})
}

// handleRenewExpired renews the certificate of an agent whose certificate
// has expired, typically a machine that was switched off for longer than
// the certificate lifetime. Without this, such an agent could never
// connect again (TLS rejects the expired certificate, and normal renewal
// needs a valid one), and someone would have to log in and re-enroll it.
//
// What is checked, in order (see agentproto.RenewExpiredRequest):
//
//  1. the nonce is ours and fresh (stops replays of old requests);
//  2. the certificate chains to our CA with the client-auth usage, judged
//     at its own expiry time (so "expired" alone is not a failure);
//  3. it expired no more than ExpiredCertGrace ago;
//  4. the signature over nonce+CSR verifies with the certificate's public
//     key: the caller holds the private key, i.e. it IS that agent, not
//     someone who copied the (public) certificate;
//  5. the CSR is for that same key (no swapping in a new key this way);
//  6. the agent exists, is not revoked, the certificate's serial is not
//     revoked and is the newest one issued to it (an old, superseded
//     certificate cannot be revived).
//
// Failures of 3 and 6 carry CodeReenrollRequired so the agent stops.
func (g *Gateway) handleRenewExpired(w http.ResponseWriter, r *http.Request) {
	if g.cfg.ExpiredCertGrace < 0 {
		writeErrCode(w, http.StatusForbidden, "renewal of expired certificates is disabled on this gateway", agentproto.CodeReenrollRequired)
		return
	}
	var req agentproto.RenewExpiredRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	now := time.Now()
	if err := g.checkNonce(req.Nonce, now); err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	cert, err := pki.ParseCertPEM([]byte(req.CertPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid certificate")
		return
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       g.cfg.CA.Pool(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: cert.NotAfter, // validity is checked separately below
	}); err != nil {
		writeErr(w, http.StatusUnauthorized, "certificate was not issued by this gateway")
		return
	}
	agentID := cert.Subject.CommonName
	if since := now.Sub(cert.NotAfter); since > g.cfg.ExpiredCertGrace {
		g.log.Warn("expired renewal refused: beyond grace window", "agent", agentID, "expired", cert.NotAfter, "grace", g.cfg.ExpiredCertGrace)
		writeErrCode(w, http.StatusForbidden, fmt.Sprintf("certificate expired %s ago, beyond the %s grace window", since.Round(time.Hour), g.cfg.ExpiredCertGrace), agentproto.CodeReenrollRequired)
		return
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		writeErr(w, http.StatusBadRequest, "unsupported key type")
		return
	}
	digest := sha256.Sum256(agentproto.RenewExpiredSigningInput(req.Nonce, req.CSRPEM))
	if !ecdsa.VerifyASN1(pub, digest[:], req.Signature) {
		writeErr(w, http.StatusUnauthorized, "signature does not match the certificate's key")
		return
	}
	csr, err := pki.ParseCSR([]byte(req.CSRPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid csr: "+err.Error())
		return
	}
	if cpub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !cpub.Equal(pub) {
		writeErr(w, http.StatusBadRequest, "csr must be for the same key as the expired certificate")
		return
	}
	serial := cert.SerialNumber.Text(16)
	rec, ok := g.renewableAgent(w, r, agentID, serial)
	if !ok {
		return
	}
	if rec.CertSerial != "" && rec.CertSerial != serial {
		g.log.Warn("expired renewal refused: superseded certificate", "agent", agentID, "serial", serial)
		writeErrCode(w, http.StatusForbidden, "this certificate was superseded by a newer one", agentproto.CodeReenrollRequired)
		return
	}
	g.issueRenewal(w, r, rec, []byte(req.CSRPEM), "renewed after expiry")
}

// DownloadHandler serves agent binaries from dir for the route
// "GET /agent/v1/download/{os}/{arch}". Files must be named
//
//	patchwright-agent-linux-amd64
//	patchwright-agent-linux-arm64
//	patchwright-agent-windows-amd64.exe
//
// each with a sibling "<name>.sha256" holding the lowercase hex digest.
// Requesting ".../{arch}.sha256" returns that digest. It is exported so the
// main API server can mount the same handler on its own (publicly trusted)
// HTTPS port, which is what deploy scripts download from.
func DownloadHandler(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goos, arch := r.PathValue("os"), r.PathValue("arch")
		wantSum := strings.HasSuffix(arch, ".sha256")
		arch = strings.TrimSuffix(arch, ".sha256")
		// Whitelist: never build a file path from unchecked user input.
		if (goos != "linux" && goos != "windows") || (arch != "amd64" && arch != "arm64") {
			http.NotFound(w, r)
			return
		}
		name := fmt.Sprintf("patchwright-agent-%s-%s", goos, arch)
		if goos == "windows" {
			name += ".exe"
		}
		if wantSum {
			name += ".sha256"
		}
		p := filepath.Join(dir, name)
		f, err := os.Open(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if wantSum {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename="+name)
		}
		http.ServeContent(w, r, name, st.ModTime(), f)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) { writeErrCode(w, code, msg, "") }

func writeErrCode(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(agentproto.ErrorResponse{Error: msg, Code: code})
}
