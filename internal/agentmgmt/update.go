package agentmgmt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wilminator/patchwright/internal/agent/updatesign"
	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/version"
)

// Agent self-update, server side (docs/agent.md, "Updating agents").
//
// The server never updates anything on its own: an operator asks for it
// (one agent, a selection, or a server group) and this file pushes the
// agent binary from the download directory through the agent's tunnel. The
// agent verifies, swaps itself and rolls back if the new version does not
// reconnect; here we only track what was asked for and what the agent
// reported, so the UI can show "updating", "updated" or "rolled back".

// How long an update may stay "updating" before it counts as failed: the
// agent waits 5 minutes for the new version to reconnect before rolling
// back, plus the time to roll back and reconnect.
const updateGrace = 12 * time.Minute

// How long the UI keeps showing the outcome of an update.
const (
	updatedShownFor = 24 * time.Hour
	failureShownFor = 7 * 24 * time.Hour
)

// Update statuses in UpdateInfo.Status.
const (
	UpdateUpdating   = "updating"
	UpdateUpdated    = "updated"
	UpdateRolledBack = "rolled_back"
	UpdateFailed     = "failed"
)

// UpdateInfo is what the API shows about the agent's last requested update.
type UpdateInfo struct {
	Status      string     `json:"status"`
	From        string     `json:"from,omitempty"`
	Target      string     `json:"target"`
	Message     string     `json:"message,omitempty"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
}

// AgentBinary is an agent executable the server can push.
type AgentBinary struct {
	Path    string
	Version string
	SHA256  string
	Size    int64
	// Signature is the Sigstore bundle (JSON) for the binary, "" if unsigned.
	Signature string
}

// binaryName is the file name the download handler also uses.
func binaryName(goos, arch string) (string, bool) {
	if (goos != "linux" && goos != "windows") || (arch != "amd64" && arch != "arm64") {
		return "", false
	}
	n := fmt.Sprintf("patchwright-agent-%s-%s", goos, arch)
	if goos == "windows" {
		n += ".exe"
	}
	return n, true
}

type binaryCacheKey struct {
	path string
	mod  time.Time
	size int64
}

type binaryCache struct {
	mu sync.Mutex
	m  map[binaryCacheKey]AgentBinary
}

// latestVersion is the version of the agent binary served for goos/arch
// ("" when there is none). It reads only the small <name>.version file,
// so listing agents never hashes executables.
func (m *Manager) latestVersion(goos, arch string) string {
	name, ok := binaryName(goos, arch)
	if !ok || m.cfg.AgentDownloadDir == "" {
		return ""
	}
	if _, err := os.Stat(filepath.Join(m.cfg.AgentDownloadDir, name)); err != nil {
		return ""
	}
	return m.versionOf(name)
}

// versionOf reads <name>.version, falling back to the server's own version:
// the images and `make agents` build the agents with the server's version.
func (m *Manager) versionOf(name string) string {
	if b, err := os.ReadFile(filepath.Join(m.cfg.AgentDownloadDir, name+".version")); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v
		}
	}
	return m.cfg.ServerVersion
}

// Binary finds and verifies the agent executable for goos/arch. The file's
// real SHA-256 must agree with the published <name>.sha256 (when there is
// one): a mismatch means the download directory is half-updated or
// tampered with, and nothing is pushed.
func (m *Manager) Binary(goos, arch string) (AgentBinary, error) {
	name, ok := binaryName(goos, arch)
	if !ok {
		return AgentBinary{}, fmt.Errorf("no agent binaries exist for %s/%s", goos, arch)
	}
	if m.cfg.AgentDownloadDir == "" {
		return AgentBinary{}, errors.New("the server has no agent download directory (PATCHWRIGHT_AGENT_DOWNLOAD_DIR)")
	}
	path := filepath.Join(m.cfg.AgentDownloadDir, name)
	st, err := os.Stat(path)
	if err != nil {
		return AgentBinary{}, fmt.Errorf("the server has no agent binary for %s/%s", goos, arch)
	}
	key := binaryCacheKey{path, st.ModTime(), st.Size()}
	m.binCache.mu.Lock()
	defer m.binCache.mu.Unlock()
	if b, ok := m.binCache.m[key]; ok {
		return b, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return AgentBinary{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return AgentBinary{}, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if want, err := os.ReadFile(path + ".sha256"); err == nil {
		if got := strings.ToLower(strings.Fields(string(want) + " ")[0]); got != sum {
			return AgentBinary{}, fmt.Errorf("%s does not match its %s.sha256 file; refusing to push it", name, name)
		}
	}
	b := AgentBinary{Path: path, Version: m.versionOf(name), SHA256: sum, Size: st.Size()}
	if bundle, err := os.ReadFile(path + updatesign.BundleSuffix); err == nil {
		// Check what the agent will check, so a bad pairing fails here with a
		// clear message instead of on every agent.
		verify := m.cfg.VerifyBundle
		if verify == nil {
			verify = updatesign.Verify
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return AgentBinary{}, err
		}
		if err := verify(bundle, f); err != nil {
			return AgentBinary{}, fmt.Errorf("%s has a signature that does not verify; refusing to push it: %w", name, err)
		}
		b.Signature = string(bundle)
	} else if !m.cfg.AllowUnsignedAgents {
		return AgentBinary{}, fmt.Errorf("%s has no signature file (%s%s). Official images are signed by the release workflow; for a local build set PATCHWRIGHT_ALLOW_UNSIGNED_AGENTS=true here and install the agents with --allow-unsigned-updates", name, name, updatesign.BundleSuffix)
	}
	if m.binCache.m == nil {
		m.binCache.m = map[binaryCacheKey]AgentBinary{}
	}
	clear(m.binCache.m) // only the current files matter
	m.binCache.m[key] = b
	return b, nil
}

// isOutdated reports whether an agent on `have` should move to `latest`.
// Real versions compare numerically (an agent newer than the server is not
// outdated); anything else, like "dev", only counts as outdated when it
// differs.
func isOutdated(have, latest string) bool {
	if have == "" || latest == "" {
		return false
	}
	if c, ok := version.Compare(have, latest); ok {
		return c < 0
	}
	return have != latest
}

// decorateUpdate fills the update fields of an agent for the API.
func (m *Manager) decorateUpdate(a *Agent, live map[string]gateway.AgentInfo, now time.Time) {
	info, isLive := live[a.ID]
	features, report := a.Features, a.UpdateReport
	if isLive {
		features = info.Features
		if info.LastUpdate != nil {
			report = info.LastUpdate
		}
	}
	supported := slices.Contains(features, agentproto.FeatureUpdate)
	a.LatestVersion = m.latestVersion(a.OS, a.Arch)
	a.Outdated = a.Status == StatusActive && isOutdated(a.Version, a.LatestVersion)
	if a.Status == StatusActive {
		a.UpdateSupported = &supported
	}
	a.Update = m.updateInfo(*a, report, now)
	if a.Outdated {
		switch {
		case !supported:
			a.UpdateUnavailable = "This agent is too old to update itself (or was not started as the installed service). Redeploy it from its server's page, or run install --force on the host."
		case !isLive:
			a.UpdateUnavailable = "The agent is offline; update it once it has reconnected."
		}
	}
}

func (m *Manager) updateInfo(a Agent, report *agentproto.UpdateReport, now time.Time) *UpdateInfo {
	if a.UpdateTarget == "" || a.UpdateRequestedAt == nil {
		return nil
	}
	u := &UpdateInfo{From: a.UpdateFrom, Target: a.UpdateTarget, RequestedAt: a.UpdateRequestedAt, RequestedBy: a.UpdateRequestedBy}
	age := now.Sub(*a.UpdateRequestedAt)
	switch {
	case a.Version == a.UpdateTarget:
		u.Status = UpdateUpdated
		if age > updatedShownFor {
			return nil
		}
	case report != nil && report.Target == a.UpdateTarget && !report.At.Before(a.UpdateRequestedAt.Add(-time.Minute)) &&
		(report.Status == agentproto.UpdateRolledBack || report.Status == agentproto.UpdateFailed):
		u.Status, u.Message = UpdateRolledBack, report.Message
		if report.Status == agentproto.UpdateFailed {
			u.Status = UpdateFailed
		}
		if age > failureShownFor {
			return nil
		}
	case age > updateGrace:
		u.Status = UpdateFailed
		u.Message = "The agent did not report the new version in time. It may be offline; check the host."
		if age > failureShownFor {
			return nil
		}
	default:
		u.Status = UpdateUpdating
	}
	return u
}

// UpdateResult is the outcome of asking one agent to update.
type UpdateResult struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	// Status: "started" (the agent accepted the new binary and is
	// restarting), "skipped" (nothing to do, or it cannot be done now) or
	// "failed" (the push itself failed).
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
}

// Result statuses.
const (
	ResultStarted = "started"
	ResultSkipped = "skipped"
	ResultFailed  = "failed"
)

// UpdateAgent pushes the current agent binary to one agent. It returns as
// soon as the agent has accepted it; the restart happens afterwards. It
// never returns an error: every outcome is a result, so a bulk update can
// report each agent.
func (m *Manager) UpdateAgent(ctx context.Context, ag Agent, actor string) UpdateResult {
	res := UpdateResult{AgentID: ag.ID, Hostname: ag.Hostname, From: ag.Version}
	skip := func(msg string) UpdateResult { res.Status, res.Message = ResultSkipped, msg; return res }
	fail := func(msg string) UpdateResult { res.Status, res.Message = ResultFailed, msg; return res }

	if ag.Status != StatusActive {
		return skip("the agent is " + ag.Status)
	}
	if m.cfg.Gateway == nil {
		return fail("this server process does not run the gateway, so it cannot reach agents; use the gateway process")
	}
	var info *gateway.AgentInfo
	for _, i := range m.cfg.Gateway.Agents() {
		if i.ID == ag.ID {
			i := i
			info = &i
			break
		}
	}
	if info == nil {
		return skip("the agent is offline; update it once it has reconnected")
	}
	ag.Version = info.Version
	res.From = info.Version
	if !slices.Contains(info.Features, agentproto.FeatureUpdate) {
		return skip("this agent cannot update itself (it is too old, or not running as the installed service); redeploy it from its server's page, or run install --force on the host")
	}
	bin, err := m.Binary(info.OS, info.Arch)
	if err != nil {
		return fail(err.Error())
	}
	res.To = bin.Version
	if !isOutdated(info.Version, bin.Version) {
		return skip("the agent is already on " + info.Version)
	}
	f, err := os.Open(bin.Path)
	if err != nil {
		return fail(err.Error())
	}
	defer f.Close()
	err = m.cfg.Gateway.UpdateAgent(ctx, ag.ID, gateway.UpdateOptions{Version: bin.Version, SHA256: bin.SHA256, Size: bin.Size, Binary: f, Signature: bin.Signature})
	switch {
	case errors.Is(err, gateway.ErrUpdateUnsupported):
		return skip("this agent is too old to update itself; redeploy it from its server's page, or run install --force on the host")
	case errors.Is(err, gateway.ErrNotConnected):
		return skip("the agent is offline; update it once it has reconnected")
	case err != nil:
		return fail(err.Error())
	}
	now := time.Now()
	if err := m.cfg.Store.RecordUpdateRequest(context.WithoutCancel(ctx), ag.ID, info.Version, bin.Version, actor, now); err != nil {
		m.cfg.Logger.Error("agentmgmt: record agent update", "agent", ag.ID, "err", err)
	}
	m.audit(ctx, actor, "agent.update", ag.ID, map[string]string{"hostname": ag.Hostname, "from": info.Version, "to": bin.Version})
	res.Status = ResultStarted
	res.Message = fmt.Sprintf("updating %s to %s; the agent restarts in a few seconds", info.Version, bin.Version)
	return res
}

// UpdateAgents updates several agents, a few at a time (each push moves a
// few megabytes through the gateway). Results keep the input order.
func (m *Manager) UpdateAgents(ctx context.Context, agents []Agent, actor string) []UpdateResult {
	out := make([]UpdateResult, len(agents))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range agents {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = m.UpdateAgent(ctx, agents[i], actor)
		}()
	}
	wg.Wait()
	return out
}
