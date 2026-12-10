package gateway

import (
	"encoding/json"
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
	rec, err := g.cfg.Store.GetAgent(r.Context(), agentID)
	if err != nil || rec.Revoked || g.certRevoked(r.Context(), r.TLS.PeerCertificates[0].SerialNumber.Text(16)) {
		writeErr(w, http.StatusForbidden, "agent unknown or revoked")
		return
	}
	var req agentproto.RenewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad request body")
		return
	}
	cert, err := g.cfg.CA.SignAgentCSR([]byte(req.CSRPEM), agentID, g.cfg.AgentCertValidity)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid csr: "+err.Error())
		return
	}
	rec.CertSerial, rec.CertNotAfter = cert.SerialNumber.Text(16), cert.NotAfter
	if err := g.cfg.Store.SaveAgent(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "save agent")
		return
	}
	g.log.Info("agent certificate renewed", "agent", agentID, "not_after", cert.NotAfter)
	writeJSON(w, agentproto.EnrollResponse{
		AgentID: agentID,
		CertPEM: string(pki.EncodeCertPEM(cert.Raw)),
		CAPEM:   string(g.cfg.CA.CertPEM()),
	})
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

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(agentproto.ErrorResponse{Error: msg})
}
