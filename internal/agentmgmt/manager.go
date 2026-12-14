package agentmgmt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agent/deploy"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	agentcleanup "github.com/wilminator/patchwright/scripts/agent-cleanup"
)

// JobRemoveAgent is the job kind for central removal. (deploy_agent is
// model.JobDeployAgent, which predates this package.)
const JobRemoveAgent model.JobKind = "remove_agent"

// Removal modes.
const (
	// ModeGraceful cleans the host up: through the tunnel if the agent is
	// connected, otherwise over SSH/WinRM with the cleanup script.
	ModeGraceful = "graceful"
	// ModeForce skips the host entirely and only revokes. Use it for a
	// machine that is gone, or when the host cannot be reached at all.
	ModeForce = "force"
)

// Gateway is what the manager needs from a gateway.Gateway running in the
// same process. It is optional: without it, deploy still works (it polls
// the database), graceful removal goes straight to SSH/WinRM, and revoked
// tunnels are closed by the gateway's own periodic revocation check.
type Gateway interface {
	Agents() []gateway.AgentInfo
	Disconnect(agentID string)
	Uninstall(ctx context.Context, agentID string, o gateway.UninstallOptions) error
	// SetServers pushes a gateway address list to a connected agent.
	SetServers(ctx context.Context, agentID string, servers []string) error
	// InvalidateServers drops the gateway's cached fleet-wide list.
	InvalidateServers()
	// UpdateAgent pushes a new agent executable to a connected agent.
	UpdateAgent(ctx context.Context, agentID string, o gateway.UpdateOptions) error
}

// Config configures a Manager.
type Config struct {
	Store *PG         // agent registry, tokens, CA
	Core  store.Store // servers and the audit log
	// Gateway is the in-process gateway, if this process runs that role.
	Gateway Gateway
	// GatewayAddrs are the host:port addresses agents dial, primary first,
	// from PATCHWRIGHT_GATEWAY_PUBLIC_ADDR (e.g. "pw.example.com:8443").
	// They are the default until an admin stores a list through the API
	// (see EffectiveServers).
	GatewayAddrs []string
	// DownloadBaseURL is where deploy scripts download the agent binary,
	// e.g. "https://pw.example.com" (the script appends /agent/v1/download/...).
	DownloadBaseURL string
	// DownloadPin, if set, returns the pin of the self-signed certificate
	// serving DownloadBaseURL; install scripts then trust exactly that.
	DownloadPin func() deploy.TLSPin
	// AgentDownloadDir holds the agent binaries (see gateway.DownloadHandler)
	// that agent updates are pushed from; ServerVersion is the version
	// assumed for a binary without a <name>.version file.
	AgentDownloadDir string
	ServerVersion    string
	// AllowUnsignedAgents lets the server push agent binaries that have no
	// Sigstore bundle (<name>.sigstore.json). Agents refuse them anyway
	// unless installed with --allow-unsigned-updates.
	AllowUnsignedAgents bool
	// VerifyBundle checks a bundle against a binary; default
	// updatesign.Verify. Tests replace it.
	VerifyBundle func(bundle []byte, binary io.Reader) error
	// DeployWait bounds how long deploy_agent waits for the new agent to
	// connect after the install script succeeded. Default 5 minutes.
	DeployWait time.Duration
	// PollEvery is the registry poll interval while waiting. Default 2s.
	PollEvery time.Duration
	// DeployTokenTTL is the life of the token deploy_agent creates. It only
	// has to outlive the install script. Default 30 minutes.
	DeployTokenTTL time.Duration
	// InstallTimeout bounds the install / cleanup scripts. Default 10 minutes.
	InstallTimeout time.Duration
	// GMSA manages gMSA hosts groups in Active Directory (internal/gmsa).
	// Optional: without it, deploy_agent rejects gmsa_id and removal does
	// not touch AD.
	GMSA   GMSAHosts
	Logger *slog.Logger
}

// GMSAHosts is what the jobs need from gmsa.Service: put a server's
// computer account into a gMSA's hosts group, and take it out again.
type GMSAHosts interface {
	AddServer(ctx context.Context, gmsaID, serverID int64, actor string) (gmsa.Enrollment, error)
	RemoveServer(ctx context.Context, gmsaID, serverID int64, actor string) (int, error)
	ReleaseServer(ctx context.Context, serverID int64, actor string) (int, error)
}

// Manager implements central agent management.
type Manager struct {
	cfg      Config
	binCache binaryCache
}

// New returns a Manager with defaults filled in.
func New(cfg Config) *Manager {
	if cfg.DeployWait <= 0 {
		cfg.DeployWait = 5 * time.Minute
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = 2 * time.Second
	}
	if cfg.DeployTokenTTL <= 0 {
		cfg.DeployTokenTTL = 30 * time.Minute
	}
	if cfg.InstallTimeout <= 0 {
		cfg.InstallTimeout = 10 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Manager{cfg: cfg}
}

// Registrar is the part of jobs.Runner that RegisterJobs needs.
type Registrar interface {
	Register(kind model.JobKind, h jobs.Handler)
}

// RegisterJobs installs the deploy_agent and remove_agent handlers.
func (m *Manager) RegisterJobs(r Registrar) {
	r.Register(model.JobDeployAgent, m.wrap(m.deployJob))
	r.Register(JobRemoveAgent, m.wrap(m.removeJob))
}

// jobCtx is the slice of jobs.Env the handlers use. Handlers take this
// instead of *jobs.Env so tests can drive them with fake transports
// (jobs.Env can only be built inside package jobs).
type jobCtx struct {
	out     io.Writer
	connect func(ctx context.Context, srv model.Server) (transport.Transport, error)
}

func (j jobCtx) logf(format string, args ...any) { fmt.Fprintf(j.out, format+"\n", args...) }

func (m *Manager) wrap(fn func(context.Context, model.Job, jobCtx) (any, error)) jobs.Handler {
	return func(ctx context.Context, job model.Job, env *jobs.Env) (any, error) {
		return fn(ctx, job, jobCtx{out: env.Output, connect: env.Connect})
	}
}

// directServer returns srv with "agent" removed from its transport list,
// so jobs.Env.Connect behaves like connect.DialDirect: deploying needs a
// direct SSH/WinRM session (there is no agent yet), and removing an
// offline agent must not try the tunnel it just failed to use.
func directServer(srv model.Server) model.Server {
	srv.Transports = slices.DeleteFunc(slices.Clone(srv.Transports), func(s string) bool { return s == string(transport.Agent) })
	return srv
}

// detectOS decides linux vs windows for a server whose OS may not have
// been scanned yet.
func detectOS(ctx context.Context, t transport.Transport, srv model.Server) string {
	if srv.OSFamily == "linux" || srv.OSFamily == "windows" {
		return srv.OSFamily
	}
	if t.Kind().WindowsOnly() {
		return "windows"
	}
	res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Script: "uname -s", Timeout: 30 * time.Second})
	if err == nil && res.ExitCode == 0 && strings.Contains(string(res.Stdout), "Linux") {
		return "linux"
	}
	return "windows" // SSH into Windows: cmd.exe has no uname
}

func shellFor(osName string) transport.Shell {
	if osName == "windows" {
		return transport.PowerShell
	}
	return transport.POSIX
}

// ---- deploy_agent ----

// DeployParams are the deploy_agent job parameters. Empty fields use the
// Manager's defaults (gateway addresses, download URL, stored CA) and the
// agent's install defaults (dedicated account, full sudo).
type DeployParams struct {
	// GatewayServers overrides the gateway addresses (host:port, primary
	// first). GatewayURL is the older single-address form.
	GatewayServers []string `json:"gateway_servers,omitempty"`
	GatewayURL     string   `json:"gateway_url,omitempty"`  // host:port agents dial
	DownloadURL    string   `json:"download_url,omitempty"` // base URL for the binary
	CAFingerprint  string   `json:"ca_fingerprint,omitempty"`
	RunAs          string   `json:"run_as,omitempty"`    // service | root | system
	SudoMode       string   `json:"sudo_mode,omitempty"` // full | restricted
	GMSA           string   `json:"gmsa,omitempty"`      // DOMAIN\name$
	// GMSAID runs the agent as a gMSA that Patchwright provisioned
	// (internal/gmsa): the job adds the host's computer account to the
	// gMSA's hosts group first, and fills GMSA itself.
	GMSAID      int64             `json:"gmsa_id,omitempty"`
	SHA256      map[string]string `json:"sha256,omitempty"` // "os/arch" -> hex digest
	WaitMinutes int               `json:"wait_minutes,omitempty"`
	// Proxy is passed to install --proxy (see agent.Config.Proxy).
	Proxy string `json:"proxy,omitempty"`
	// AllowLocalhost permits loopback gateway addresses, for an agent on
	// the Patchwright machine itself (see CheckReachable).
	AllowLocalhost bool `json:"allow_localhost,omitempty"`
}

// servers resolves the gateway address list for a deploy.
func (p DeployParams) servers(ctx context.Context, m *Manager) ([]string, error) {
	switch {
	case len(p.GatewayServers) > 0:
		return p.GatewayServers, nil
	case p.GatewayURL != "":
		return []string{p.GatewayURL}, nil
	}
	list, _, err := m.EffectiveServers(ctx)
	return list, err
}

// DeployResult is stored on a finished deploy_agent job.
type DeployResult struct {
	AgentID    string   `json:"agent_id"`
	OS         string   `json:"os"`
	Transports []string `json:"transports"`
	Superseded []string `json:"superseded,omitempty"` // older agents of this server, now revoked
}

func (m *Manager) deployJob(ctx context.Context, job model.Job, jc jobCtx) (_ any, err error) {
	var p DeployParams
	if len(job.Params) > 0 {
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, fmt.Errorf("bad deploy_agent params: %w", err)
		}
	}
	srv, err := m.cfg.Core.GetServer(ctx, job.ServerID)
	if err != nil {
		return nil, err
	}
	gwAddrs, err := p.servers(ctx, m)
	if err != nil {
		return nil, err
	}
	baseURL := firstNonEmpty(p.DownloadURL, m.cfg.DownloadBaseURL)
	if baseURL == "" {
		return nil, errors.New("download_url is required (PATCHWRIGHT_PUBLIC_URL is not set)")
	}
	// Checked again here (the API checks first) because a job can also be
	// queued by other means, e.g. a retry with edited parameters.
	if err := CheckReachable(gwAddrs, p.AllowLocalhost); err != nil {
		return nil, err
	}
	fp := p.CAFingerprint
	if fp == "" {
		if fp, err = m.cfg.Store.CAFingerprint(ctx); err != nil {
			return nil, fmt.Errorf("read gateway CA fingerprint: %w", err)
		}
	}

	t, err := jc.connect(ctx, directServer(srv))
	if err != nil {
		return nil, err
	}
	defer t.Close()
	osName := detectOS(ctx, t, srv)
	if srv.SupportNotice != "" {
		jc.logf("warning: %s", srv.SupportNotice)
	}

	if p.GMSAID != 0 {
		enr, gerr := m.enrollGMSA(ctx, p, osName, srv, job.RequestedBy, jc)
		if gerr != nil {
			return nil, gerr
		}
		p.GMSA = enr.Principal
		if enr.Added {
			// The membership is new: if the deploy fails, take it back
			// out so a failed deploy leaves AD as it found it. (err is
			// the named result, so this sees whatever the job returns.)
			defer func() {
				if err == nil {
					return
				}
				if _, rerr := m.cfg.GMSA.RemoveServer(context.WithoutCancel(ctx), p.GMSAID, srv.ID, job.RequestedBy); rerr != nil {
					jc.logf("deploy failed; also could not take %s back out of the gMSA hosts group: %v", enr.ComputerDN, rerr)
				} else {
					jc.logf("deploy failed; took %s back out of the gMSA hosts group", enr.ComputerDN)
				}
			}()
		}
	}

	// The token is bound to this server: the gateway links the agent that
	// enrolls with it to srv. It is created only now, after we know the
	// host is reachable, so a failed connection does not leave tokens
	// lying around.
	token, err := gateway.IssueEnrollmentToken(ctx, m.cfg.Store, m.cfg.DeployTokenTTL, &srv.ID, job.RequestedBy)
	if err != nil {
		return nil, fmt.Errorf("create enrollment token: %w", err)
	}
	params := deploy.Params{
		OS: osName, BaseURL: baseURL, Servers: gwAddrs, Token: token, CAFingerprint: fp,
		Pin: m.downloadPin(), SHA256: p.SHA256, RunAs: p.RunAs, SudoMode: p.SudoMode, GMSA: p.GMSA, Proxy: p.Proxy,
		AllowUnsigned: m.cfg.AllowUnsignedAgents,
	}
	if osName == "windows" {
		// Windows logs script text, so the token travels as a file that
		// the script deletes (see package deploy).
		params.TokenFile = "C:/Windows/Temp/patchwright-enroll-" + randomName() + ".token"
		defer func() {
			if err != nil {
				removeTokenFile(ctx, t, params.TokenFile, jc)
			}
		}()
		if err := t.Put(ctx, params.TokenFile, strings.NewReader(token), 0o600); err != nil {
			return nil, fmt.Errorf("upload enrollment token: %w", err)
		}
	}
	script := deploy.Script(params)
	// Never log the script: on Linux it contains the token. The output is
	// filtered too, in case anything on the host echoes it back.
	jc.logf("installing patchwright-agent on %s (%s) over %s; gateway %s, CA %s (enrollment token redacted)",
		srv.Name, osName, t.Kind(), strings.Join(gwAddrs, ", "), fp)
	secrets := []string{token}
	if pw := proxyPassword(p.Proxy); pw != "" {
		secrets = append(secrets, pw)
	}
	if err := m.runScript(ctx, t, osName, script, jc.out, secrets); err != nil {
		return nil, fmt.Errorf("install script: %w", err)
	}

	wait := m.cfg.DeployWait
	if p.WaitMinutes > 0 {
		wait = time.Duration(p.WaitMinutes) * time.Minute
	}
	jc.logf("install finished; waiting up to %s for the agent to connect", wait)
	a, err := m.waitForToken(ctx, gateway.HashToken(token), wait)
	if err != nil {
		return nil, err
	}
	jc.logf("agent %s connected (%s %s/%s, version %s)", a.ID, a.Hostname, a.OS, a.Arch, a.Version)
	if err := m.cfg.Store.LinkServer(ctx, a.ID, srv.ID); err != nil {
		return nil, err
	}

	out := DeployResult{AgentID: a.ID, OS: osName}
	// A redeploy (install --force) enrolls a brand-new identity. The old
	// one is now dead weight with a still-valid certificate: revoke it.
	others, err := m.cfg.Store.List(ctx, Filter{ServerID: &srv.ID})
	if err != nil {
		return nil, err
	}
	for _, o := range others {
		if o.ID == a.ID || o.Status != StatusActive {
			continue
		}
		if _, err := m.cfg.Store.Revoke(ctx, o.ID, StatusRemoved, "superseded by "+a.ID); err != nil {
			return nil, err
		}
		m.disconnect(o.ID)
		out.Superseded = append(out.Superseded, o.ID)
		jc.logf("revoked superseded agent %s", o.ID)
	}

	transports, err := m.setAgentTransport(ctx, srv.ID, true)
	if err != nil {
		return nil, fmt.Errorf("update server transports: %w", err)
	}
	out.Transports = transports
	jc.logf("server transports are now %v", transports)
	if p.GMSAID == 0 && p.GMSA == "" && m.cfg.GMSA != nil {
		// The host no longer runs the agent as a gMSA (if it ever did):
		// it does not need to be able to fetch the password any more.
		if n, err := m.cfg.GMSA.ReleaseServer(context.WithoutCancel(ctx), srv.ID, job.RequestedBy); err != nil {
			jc.logf("warning: could not take the host out of gMSA hosts groups it no longer needs: %v", err)
		} else if n > 0 {
			jc.logf("took the host out of %d gMSA hosts group(s) it no longer needs", n)
		}
	}
	m.audit(ctx, job.RequestedBy, "agent.deploy", "agent:"+a.ID, map[string]any{"server_id": srv.ID, "job_id": job.ID})
	return out, nil
}

// randomName returns an unguessable file name part.
func randomName() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return hex.EncodeToString(b)
}

// removeTokenFile deletes the uploaded enrollment token after a failed
// deploy; the install script normally does it itself. It runs even when the
// job was cancelled.
func removeTokenFile(ctx context.Context, t transport.Transport, path string, jc jobCtx) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	_, err := t.Run(ctx, transport.Command{
		Shell:  transport.PowerShell,
		Script: "if (Test-Path -LiteralPath " + psQuote(path) + ") { Remove-Item -Force -LiteralPath " + psQuote(path) + " }",
	})
	if err != nil {
		jc.logf("warning: could not remove the enrollment token file %s: %v", path, err)
	}
}

// enrollGMSA checks the gmsa_id request and adds the host to the gMSA's
// hosts group.
func (m *Manager) enrollGMSA(ctx context.Context, p DeployParams, osName string, srv model.Server, actor string, jc jobCtx) (gmsa.Enrollment, error) {
	if m.cfg.GMSA == nil {
		return gmsa.Enrollment{}, errors.New("gmsa_id given but gMSA management is not available in this worker")
	}
	if osName != "windows" {
		return gmsa.Enrollment{}, fmt.Errorf("gmsa_id is for Windows hosts; %s runs %s", srv.Name, osName)
	}
	enr, err := m.cfg.GMSA.AddServer(ctx, p.GMSAID, srv.ID, actor)
	if err != nil {
		return enr, fmt.Errorf("gMSA: %w", err)
	}
	if p.GMSA != "" && !strings.EqualFold(p.GMSA, enr.Principal) {
		if enr.Added {
			_, _ = m.cfg.GMSA.RemoveServer(context.WithoutCancel(ctx), p.GMSAID, srv.ID, actor)
		}
		return enr, fmt.Errorf("gmsa %q does not match gmsa_id %d (%s); pass one or the other", p.GMSA, p.GMSAID, enr.Principal)
	}
	if enr.Added {
		jc.logf("added %s to the hosts group of gMSA %s", enr.ComputerDN, enr.Principal)
	} else {
		jc.logf("%s is already in the hosts group of gMSA %s", enr.ComputerDN, enr.Principal)
	}
	return enr, nil
}

// waitForToken polls until the agent that consumed the token has connected.
func (m *Manager) waitForToken(ctx context.Context, hash string, wait time.Duration) (Agent, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(m.cfg.PollEvery)
	defer tick.Stop()
	for {
		a, err := m.cfg.Store.AgentForToken(ctx, hash)
		switch {
		case err == nil && a.LastSeenAt != nil:
			return a, nil
		case err != nil && !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil:
			return Agent{}, err
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				if err == nil {
					return Agent{}, fmt.Errorf("agent %s enrolled but did not connect within %s: check that the host can reach the gateway", a.ID, wait)
				}
				return Agent{}, fmt.Errorf("no agent enrolled within %s: check the job output and that the host can reach the gateway", wait)
			}
			return Agent{}, ctx.Err()
		case <-tick.C:
		}
	}
}

// ---- remove_agent ----

// RemoveParams are the remove_agent job parameters.
type RemoveParams struct {
	AgentID     string `json:"agent_id,omitempty"` // default: the server's active agent
	Mode        string `json:"mode,omitempty"`     // graceful (default) | force
	Purge       bool   `json:"purge,omitempty"`
	KeepAccount bool   `json:"keep_account,omitempty"`
}

// Validate checks and defaults the mode.
func (p *RemoveParams) Validate() error {
	if p.Mode == "" {
		p.Mode = ModeGraceful
	}
	if p.Mode != ModeGraceful && p.Mode != ModeForce {
		return fmt.Errorf("mode must be %q or %q", ModeGraceful, ModeForce)
	}
	return nil
}

// RemoveResult is stored on a finished remove_agent job.
type RemoveResult struct {
	AgentID string `json:"agent_id"`
	Mode    string `json:"mode"`
	// HostCleanup says how the host was cleaned: "tunnel", "ssh", "winrm", "rpc",
	// "skipped" (force) or "failed".
	HostCleanup string   `json:"host_cleanup"`
	Transports  []string `json:"transports"`
	// GMSAGroupsLeft counts the gMSA hosts groups the server was taken
	// out of.
	GMSAGroupsLeft int `json:"gmsa_groups_left,omitempty"`
}

func (m *Manager) removeJob(ctx context.Context, job model.Job, jc jobCtx) (any, error) {
	var p RemoveParams
	if len(job.Params) > 0 {
		if err := json.Unmarshal(job.Params, &p); err != nil {
			return nil, fmt.Errorf("bad remove_agent params: %w", err)
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var a Agent
	var err error
	if p.AgentID != "" {
		a, err = m.cfg.Store.Get(ctx, p.AgentID)
	} else {
		a, err = m.cfg.Store.ActiveForServer(ctx, job.ServerID)
	}
	if err != nil {
		return nil, fmt.Errorf("find agent: %w", err)
	}
	if a.ServerID != nil && *a.ServerID != job.ServerID {
		return nil, fmt.Errorf("agent %s belongs to server %d, not %d", a.ID, *a.ServerID, job.ServerID)
	}
	if a.ServerID == nil {
		a.ServerID = &job.ServerID // removing it from this server's transports too
	}
	srv, err := m.cfg.Core.GetServer(ctx, job.ServerID)
	if err != nil {
		return nil, err
	}
	res := RemoveResult{AgentID: a.ID, Mode: p.Mode, HostCleanup: "skipped"}

	var hostErr error
	if p.Mode == ModeGraceful {
		res.HostCleanup, hostErr = m.cleanHost(ctx, a, srv, p, jc)
	} else {
		jc.logf("force mode: not touching the host, only revoking")
	}

	// Always, whatever happened on the host: the server stops trusting the
	// agent. Use a context that survives job cancellation so a cancel in
	// the middle cannot leave a half-removed agent that is still trusted.
	cctx := context.WithoutCancel(ctx)
	if res.Transports, err = m.finishRemoval(cctx, a, job.RequestedBy, map[string]any{
		"server_id": srv.ID, "job_id": job.ID, "mode": p.Mode, "purge": p.Purge, "host_cleanup": res.HostCleanup,
	}); err != nil {
		return res, err
	}
	jc.logf("agent %s revoked and marked removed; server transports are now %v", a.ID, res.Transports)
	var gmsaErr error
	if m.cfg.GMSA != nil {
		// Without an agent the host has no reason to fetch the gMSA
		// password any more.
		res.GMSAGroupsLeft, gmsaErr = m.cfg.GMSA.ReleaseServer(cctx, srv.ID, job.RequestedBy)
		if res.GMSAGroupsLeft > 0 {
			jc.logf("took the host out of %d gMSA hosts group(s)", res.GMSAGroupsLeft)
		}
	}
	if hostErr != nil {
		res.HostCleanup = "failed"
		return res, fmt.Errorf("agent revoked and marked removed, but cleaning up the host failed: %w (run scripts/agent-cleanup on the host by hand)", errors.Join(hostErr, gmsaErr))
	}
	if gmsaErr != nil {
		return res, fmt.Errorf("agent removed, but taking the host out of its gMSA hosts group failed: %w (remove it with DELETE /api/v1/gmsa/{id}/hosts/{server_id})", gmsaErr)
	}
	return res, nil
}

// cleanHost uninstalls through the tunnel if possible, else over SSH/WinRM.
func (m *Manager) cleanHost(ctx context.Context, a Agent, srv model.Server, p RemoveParams, jc jobCtx) (string, error) {
	opts := gateway.UninstallOptions{Purge: p.Purge, KeepAccount: p.KeepAccount}
	if m.cfg.Gateway != nil {
		err := m.cfg.Gateway.Uninstall(ctx, a.ID, opts)
		if err == nil {
			jc.logf("agent %s acknowledged the uninstall request; it removes itself in a few seconds", a.ID)
			return "tunnel", nil
		}
		jc.logf("uninstall through the tunnel not possible (%v); falling back to SSH/WinRM", err)
	} else {
		jc.logf("no gateway in this worker; cleaning up over SSH/WinRM")
	}
	t, err := jc.connect(ctx, directServer(srv))
	if err != nil {
		return "failed", err
	}
	defer t.Close()
	osName := a.OS
	if osName != "linux" && osName != "windows" {
		osName = detectOS(ctx, t, srv)
	}
	co := agentcleanup.Options{Purge: p.Purge, KeepAccount: p.KeepAccount}
	script := agentcleanup.LinuxScript(co)
	if osName == "windows" {
		script = agentcleanup.WindowsScript(co)
	}
	jc.logf("running the %s cleanup script over %s", osName, t.Kind())
	if err := m.runScript(ctx, t, osName, script, jc.out, nil); err != nil {
		return "failed", fmt.Errorf("cleanup script: %w", err)
	}
	return string(t.Kind()), nil
}

// runScript runs an install or cleanup script and copies its output, without
// the secrets, to the job log. PowerShell sends its errors as XML, which can
// only be turned into text once it is complete, so on Windows they follow the
// rest of the output.
func (m *Manager) runScript(ctx context.Context, t transport.Transport, osName, script string, out io.Writer, secrets []string) error {
	rw := newRedactWriter(out, secrets...)
	defer rw.Close()
	cmd := transport.Command{
		Shell: shellFor(osName), Script: script, Sudo: osName == "linux",
		Private: len(secrets) > 0,
		Timeout: m.cfg.InstallTimeout, Stdout: rw, Stderr: rw,
	}
	if osName == "windows" {
		cmd.Stderr = nil
	}
	res, err := t.Run(ctx, cmd)
	reason := ""
	if osName == "windows" {
		if text := transport.ErrorText(res.Stderr); text != "" {
			_, _ = io.WriteString(rw, "\n"+text+"\n")
			// PowerShell wraps the message and adds where in the script it was thrown.
			msg, _, _ := strings.Cut(text, "\nAt line:")
			reason = redact(strings.Join(strings.Fields(msg), " "), secrets)
		}
	}
	switch {
	case err != nil:
		return errors.New(redact(err.Error(), secrets))
	case res.ExitCode != 0 && reason != "":
		return fmt.Errorf("exited with code %d: %s", res.ExitCode, reason)
	case res.ExitCode != 0:
		return fmt.Errorf("exited with code %d (see job output)", res.ExitCode)
	}
	return nil
}

// finishRemoval is the central half of removal: revoke (cert serial
// included), mark removed, close the tunnel, take "agent" out of the
// server's transports, audit.
func (m *Manager) finishRemoval(ctx context.Context, a Agent, actor string, details map[string]any) ([]string, error) {
	if _, err := m.cfg.Store.Revoke(ctx, a.ID, StatusRemoved, "removed"); err != nil {
		return nil, fmt.Errorf("revoke: %w", err)
	}
	m.disconnect(a.ID)
	var transports []string
	if a.ServerID != nil {
		var err error
		if transports, err = m.setAgentTransport(ctx, *a.ServerID, false); err != nil {
			return nil, fmt.Errorf("update server transports: %w", err)
		}
	}
	m.audit(ctx, actor, "agent.remove", "agent:"+a.ID, details)
	return transports, nil
}

// RemoveUnlinked removes an agent that is not linked to any server. There
// is no server to run a job against (or to SSH into), so only the tunnel
// path is tried, synchronously; it is quick because the agent just
// schedules its own removal.
func (m *Manager) RemoveUnlinked(ctx context.Context, a Agent, p RemoveParams, actor string) (RemoveResult, error) {
	res := RemoveResult{AgentID: a.ID, Mode: p.Mode, HostCleanup: "skipped"}
	var hostErr error
	if p.Mode == ModeGraceful {
		if m.cfg.Gateway == nil {
			hostErr = errors.New("agent is not linked to a server and no gateway runs in this process")
		} else if hostErr = m.cfg.Gateway.Uninstall(ctx, a.ID, gateway.UninstallOptions{Purge: p.Purge, KeepAccount: p.KeepAccount}); hostErr == nil {
			res.HostCleanup = "tunnel"
		}
	}
	if _, err := m.finishRemoval(context.WithoutCancel(ctx), a, actor, map[string]any{"mode": p.Mode, "host_cleanup": res.HostCleanup}); err != nil {
		return res, err
	}
	if hostErr != nil {
		res.HostCleanup = "failed"
	}
	return res, nil
}

// Revoke revokes an agent without touching the host or its server's
// transports (an admin's emergency brake: "this certificate must stop
// working now"). The agent can be removed properly afterwards.
func (m *Manager) Revoke(ctx context.Context, id, actor string) (Agent, error) {
	a, err := m.cfg.Store.Revoke(ctx, id, StatusRevoked, "revoked by "+actor)
	if err != nil {
		return a, err
	}
	m.disconnect(id)
	m.audit(ctx, actor, "agent.revoke", "agent:"+id, nil)
	return a, nil
}

// StaleResult reports what CleanupStale did (or would do).
type StaleResult struct {
	DryRun bool    `json:"dry_run"`
	Cutoff string  `json:"cutoff"`
	Agents []Agent `json:"agents"`
}

// CleanupStale revokes active agents not seen for olderThan, marks them
// stale and takes "agent" out of their servers' transports, so jobs go
// back to SSH/WinRM. Agents with a live tunnel in this process are never
// stale, whatever the database says. With dryRun nothing changes.
func (m *Manager) CleanupStale(ctx context.Context, olderThan time.Duration, dryRun bool, actor string) (StaleResult, error) {
	cutoff := time.Now().Add(-olderThan)
	out := StaleResult{DryRun: dryRun, Cutoff: cutoff.UTC().Format(time.RFC3339), Agents: []Agent{}}
	list, err := m.cfg.Store.ListStale(ctx, cutoff)
	if err != nil {
		return out, err
	}
	live := m.live()
	for _, a := range list {
		if _, ok := live[a.ID]; ok {
			continue
		}
		if !dryRun {
			if a, err = m.cfg.Store.Revoke(ctx, a.ID, StatusStale, "stale"); err != nil {
				return out, err
			}
			if a.ServerID != nil {
				if _, err := m.setAgentTransport(ctx, *a.ServerID, false); err != nil {
					return out, err
				}
			}
		}
		out.Agents = append(out.Agents, a)
	}
	if !dryRun && len(out.Agents) > 0 {
		ids := make([]string, len(out.Agents))
		for i, a := range out.Agents {
			ids[i] = a.ID
		}
		m.audit(ctx, actor, "agent.cleanup_stale", "agents", map[string]any{"older_than": olderThan.String(), "agents": ids})
	}
	return out, nil
}

// ---- helpers ----

// setAgentTransport puts "agent" first in the server's transport list
// (on=true), keeping SSH/WinRM after it as the fallback, or removes it.
func (m *Manager) setAgentTransport(ctx context.Context, serverID int64, on bool) ([]string, error) {
	srv, err := m.cfg.Core.GetServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	next := directServer(srv).Transports
	if on {
		next = append([]string{string(transport.Agent)}, next...)
	}
	if slices.Equal(next, srv.Transports) {
		return next, nil
	}
	srv.Transports = next
	if _, err := m.cfg.Core.UpdateServer(ctx, srv); err != nil {
		return nil, err
	}
	return next, nil
}

func (m *Manager) disconnect(id string) {
	if m.cfg.Gateway != nil {
		m.cfg.Gateway.Disconnect(id)
	}
}

// live maps connected agent IDs to their session info.
func (m *Manager) live() map[string]gateway.AgentInfo {
	out := map[string]gateway.AgentInfo{}
	if m.cfg.Gateway != nil {
		for _, i := range m.cfg.Gateway.Agents() {
			out[i.ID] = i
		}
	}
	return out
}

// decorate fills Connected/RemoteAddr/AgentServers from the live gateway.
func (m *Manager) decorate(list []Agent) {
	live := m.live()
	now := time.Now()
	for i := range list {
		m.decorateUpdate(&list[i], live, now)
		if info, ok := live[list[i].ID]; ok {
			list[i].Connected, list[i].RemoteAddr, list[i].AgentServers = true, info.RemoteAddr, info.Servers
		}
	}
}

func (m *Manager) audit(ctx context.Context, actor, action, target string, details any) {
	var raw json.RawMessage
	if details != nil {
		raw, _ = json.Marshal(details)
	}
	if err := m.cfg.Core.Audit(context.WithoutCancel(ctx), model.AuditEntry{Actor: actor, Action: action, Target: target, Details: raw}); err != nil {
		m.cfg.Logger.Error("agentmgmt: audit write failed", "action", action, "target", target, "err", err)
	}
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func (m *Manager) downloadPin() deploy.TLSPin {
	if m.cfg.DownloadPin == nil {
		return deploy.TLSPin{}
	}
	return m.cfg.DownloadPin()
}
