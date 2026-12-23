package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agentmgmt"
	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/baseline"
	"github.com/wilminator/patchwright/internal/bootstrap"
	"github.com/wilminator/patchwright/internal/catalog"
	"github.com/wilminator/patchwright/internal/deploy"
	"github.com/wilminator/patchwright/internal/directscan"
	"github.com/wilminator/patchwright/internal/discovery"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/snapshot/ossnap"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/connect"
	"github.com/wilminator/patchwright/internal/vault"
	"github.com/wilminator/patchwright/internal/winaccess"
)

// This file holds the small adapters that let packages which were written
// independently (and deliberately do not import each other) work together.
// Each one is a few lines; keeping them here, in the one package that sees
// everything, avoids import cycles between the subsystems.

// dialer opens transports to servers. It implements jobs.DialFunc with
// agent support layered on top of connect.Dial:
//
//   - connect.Dial walks the server's transport list (e.g. ["agent","ssh"]).
//     When it reaches "agent" it stops with connect.ErrAgentTransport,
//     because only the gateway holds agent tunnels.
//   - We then look up the server's active agent (agentmgmt registry) and ask
//     the in-process gateway for a transport over its tunnel.
//   - If there is no gateway in this process, no active agent, or the agent
//     is not connected right now, we fall back to the remaining direct
//     transports with connect.DialDirect, so an agent outage degrades to
//     SSH/WinRM instead of failing the job.
//
// Agent tunnels terminate in the process running the gateway role, so a
// worker can only use them when it runs in the same process as the gateway
// (the default all-in-one deployment).
type dialer struct {
	gw     *gateway.Gateway // nil unless the gateway role runs here
	agents *agentmgmt.PG
}

func (d *dialer) Dial(ctx context.Context, srv model.Server, cred *model.Credential, secret model.Secret, onNewHostKey func(fp, ip string) error) (transport.Transport, error) {
	t, err := connect.Dial(ctx, srv, cred, secret, onNewHostKey)
	if err == nil || !errors.Is(err, connect.ErrAgentTransport) {
		return t, err
	}
	t, agentErr := d.agentTransport(ctx, srv.ID)
	if agentErr == nil {
		return t, nil
	}
	t, derr := connect.DialDirect(ctx, srv, cred, secret, onNewHostKey)
	if derr != nil {
		return nil, errors.Join(fmt.Errorf("agent: %w", agentErr), derr)
	}
	return t, nil
}

func (d *dialer) agentTransport(ctx context.Context, serverID int64) (transport.Transport, error) {
	if d.gw == nil {
		return nil, errors.New("the gateway role does not run in this process")
	}
	a, err := d.agents.ActiveForServer(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("no active agent: %w", err)
	}
	return d.gw.Transport(a.ID)
}

// detectOS implements jobs.DetectFunc. WinRM and RPC only reach Windows, so we
// ask Windows directly. SSH and agent may reach either (OpenSSH runs on
// Windows too); Linux is far more common there, so try it first and fall
// back to Windows.
func detectOS(ctx context.Context, t transport.Transport) (osdriver.OSInfo, error) {
	if t.Kind().WindowsOnly() {
		return osdriver.DetectWindows(ctx, t)
	}
	info, lerr := osdriver.DetectLinux(ctx, t)
	if lerr == nil {
		return info, nil
	}
	info, werr := osdriver.DetectWindows(ctx, t)
	if werr == nil {
		return info, nil
	}
	return osdriver.OSInfo{}, fmt.Errorf("detect OS: linux: %v; windows: %v", lerr, werr)
}

// connector implements deploy.Connector: open a transport to a server
// outside of a job (deployment validation scripts and health checks).
// It does what jobs.Env.Connect does inside a job: decrypt the
// credential just for this call, and pin a first-seen SSH host key.
type connector struct {
	store  store.Store
	sealer vault.Sealer
	dial   jobs.DialFunc
	certs  jobs.CertIssuer // signs certificate logins; nil when the CA is off
}

func (c *connector) Connect(ctx context.Context, serverID int64) (transport.Transport, model.Server, error) {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return nil, srv, err
	}
	t, err := c.connectServer(ctx, srv)
	return t, srv, err
}

// connectServer dials srv as given, which may differ from the stored
// record (LoginHTTPS tries a transport the server does not use yet).
func (c *connector) connectServer(ctx context.Context, srv model.Server) (transport.Transport, error) {
	return c.connectServerAs(ctx, srv, nil)
}

// connectServerAs is connectServer with a chance to change the credential
// and its secret in memory (never stored) before dialing.
func (c *connector) connectServerAs(ctx context.Context, srv model.Server, tweak func(*model.Credential, *model.Secret) error) (transport.Transport, error) {
	var (
		cred   *model.Credential
		secret model.Secret
	)
	if id := srv.ConnCredentialID(); id != nil { // own credential, or a group's default
		cr, err := c.store.GetCredential(ctx, *id)
		if err != nil {
			return nil, err
		}
		ct, wk, err := c.store.GetCredentialSecret(ctx, cr.ID)
		if err != nil {
			return nil, err
		}
		if secret, err = vault.OpenSecret(ctx, c.sealer, ct, wk); err != nil {
			return nil, err
		}
		if cr.SSHAuth == model.SSHAuthCert {
			if c.certs == nil {
				return nil, fmt.Errorf("credential %q signs in with a certificate, but the SSH certificate authority is not available", cr.Name)
			}
			key, cert, detail, err := c.certs(ctx, cr)
			if err != nil {
				return nil, fmt.Errorf("issue SSH certificate for %q: %w", cr.Name, err)
			}
			secret.PrivateKey, secret.Certificate = key, cert
			raw, _ := json.Marshal(detail)
			_ = c.store.Audit(context.WithoutCancel(ctx), model.AuditEntry{Actor: "system", Action: "credential.use",
				Target: fmt.Sprintf("credential:%d", cr.ID), Details: raw})
		}
		cred = &cr
	}
	if tweak != nil {
		if cred == nil {
			cred = &model.Credential{} // the tweak supplies a one-time login
		}
		if err := tweak(cred, &secret); err != nil {
			return nil, err
		}
	}
	t, err := c.dial(ctx, srv, cred, secret, jobs.PinHostKey(ctx, c.store, srv, nil))
	if err != nil {
		jobs.NoteHostKeyMismatch(ctx, c.store, srv, err, nil)
	}
	return t, err
}

// LoginHTTPS implements winrmhttps.Connector: log on with the server's
// credential over WinRM HTTPS on port, as jobs would once the server is
// switched to HTTPS. Only the copy in memory is changed.
func (c *connector) LoginHTTPS(ctx context.Context, serverID int64, port int, insecure bool) error {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return err
	}
	srv.Transports = []string{string(transport.WinRM)}
	srv.WinRMHTTPS = true
	srv.WinRMInsecure = insecure
	srv.Port = port
	t, err := c.connectServer(ctx, srv)
	if err != nil {
		return err
	}
	return t.Close()
}

// ConnectBootstrap implements winaccess.Connector: the server's own
// transports first, then RPC (SMB + Service Control Manager) even when it is
// not in the list, so a host with neither WinRM nor SSH can be set up.
func (c *connector) ConnectBootstrap(ctx context.Context, serverID int64) (transport.Transport, model.Server, error) {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return nil, srv, err
	}
	dial := srv
	dial.Transports = append([]string(nil), srv.Transports...)
	if !slices.Contains(dial.Transports, string(transport.RPC)) {
		dial.Transports = append(dial.Transports, string(transport.RPC))
	}
	t, err := c.connectServer(ctx, dial)
	return t, srv, err
}

// Probe implements winaccess.Connector: log on over one transport as a job
// would, without changing the stored server.
func (c *connector) Probe(ctx context.Context, serverID int64, kind transport.Kind, port int, https bool) error {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return err
	}
	srv.Transports = []string{string(kind)}
	srv.Port = port
	if kind == transport.WinRM {
		srv.WinRMHTTPS = https
	}
	t, err := c.connectServer(ctx, srv)
	if err != nil {
		return err
	}
	return t.Close()
}

// jobWaiter adds Wait to jobs.Runner so it satisfies deploy.JobRunner.
//
// Wait polls our jobs table instead of listening for an in-memory event
// because the job may run in another worker process, or may have been
// enqueued by a previous process (the orchestrator resumes deployments
// after a restart). The database is the only thing every process shares.
type jobWaiter struct {
	*jobs.Runner
	store store.Store
	every time.Duration
}

func (w jobWaiter) Wait(ctx context.Context, id int64) (model.Job, error) {
	every := w.every
	if every <= 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		j, err := w.store.GetJob(ctx, id)
		if err != nil {
			return j, err
		}
		if j.Status.Finished() {
			return j, nil
		}
		select {
		case <-ctx.Done():
			return j, ctx.Err()
		case <-t.C:
		}
	}
}

// snapshotter adapts snapshot.Service to deploy.Snapshotter.
type snapshotter struct {
	svc  *snapshot.Service
	conn deploy.Connector
}

// CheckUndo implements deploy.UndoChecker. Hypervisor, cloud and disk-level
// snapshots undo everything, so only a server whose method reinstalls old
// package versions is asked whether they are still downloadable.
func (s snapshotter) CheckUndo(ctx context.Context, serverID int64, p model.InstallParams) error {
	if deploy.SnapshotAllFrom(ctx) {
		ctx = snapshot.WithForce(ctx)
	}
	_, st, err := s.svc.TargetFor(ctx, serverID)
	if errors.Is(err, snapshot.ErrDisabled) {
		return nil // opted out by policy; Take says so on the server's row
	}
	if errors.Is(err, snapshot.ErrNoTarget) {
		return fmt.Errorf("%w: %w", deploy.ErrSnapshotUnavailable, err)
	}
	if err != nil {
		return err
	}
	_, cfg, err := s.svc.Provider(ctx, st.ProviderID)
	if err != nil {
		return err
	}
	if cfg.Kind != snapshot.KindOS {
		return nil
	}
	vm, err := s.svc.LocateServer(ctx, serverID)
	if errors.Is(err, snapshot.ErrUnsupported) {
		return fmt.Errorf("%w: %w", deploy.ErrSnapshotUnavailable, err)
	}
	if err != nil {
		return err
	}
	if !ossnap.NeedsOldVersions(ossnap.Method(vm.Extra["method"])) {
		return nil
	}
	t, _, err := s.conn.Connect(ctx, serverID)
	if err != nil {
		return err
	}
	defer t.Close()
	info, err := detectOS(ctx, t)
	if err != nil {
		return err
	}
	name, err := osdriver.DriverFor(info)
	if err != nil {
		return err
	}
	d, ok := osdriver.Get(name)
	if !ok {
		return fmt.Errorf("driver %q is not available in this build", name)
	}
	ups, err := d.AvailableUpdates(ctx, t) // refreshes the package lists
	if err != nil {
		return err
	}
	ups = osdriver.Select(ups, p)
	missing, err := ossnap.MissingVersions(ctx, t, name, ups)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return &deploy.CannotUndoError{Packages: missing, Total: len(ups)}
	}
	return nil
}

// Take maps "nothing can snapshot this server" (no target and no OS-level
// provider, or the OS-level provider found no method on the host) to
// deploy.ErrSnapshotUnavailable, which the plan's snapshot_required option
// handles. Every other error still fails the server.
func (s snapshotter) Take(ctx context.Context, serverID int64, label string) (int64, error) {
	if deploy.SnapshotAllFrom(ctx) {
		ctx = snapshot.WithForce(ctx)
	}
	rec, err := s.svc.TakeSnapshot(ctx, serverID, label)
	if errors.Is(err, snapshot.ErrDisabled) {
		return 0, fmt.Errorf("%w: %w", deploy.ErrSnapshotDisabled, err)
	}
	if errors.Is(err, snapshot.ErrNoTarget) || errors.Is(err, snapshot.ErrUnsupported) {
		return 0, fmt.Errorf("%w: %w", deploy.ErrSnapshotUnavailable, err)
	}
	if err != nil {
		return 0, err
	}
	return rec.ID, nil
}

func (s snapshotter) Revert(ctx context.Context, snapshotID int64) error {
	return s.svc.RevertSnapshot(ctx, snapshotID)
}

// appCheckHandler runs model.JobAppCheck: connect and let the catalog
// detect third-party application versions.
func appCheckHandler(c *catalog.Checker) jobs.Handler {
	return func(ctx context.Context, job model.Job, env *jobs.Env) (any, error) {
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
		t, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		return c.RunAppCheck(ctx, t, srv, env.Output)
	}
}

// deployArtifactHandler runs model.JobDeployArtifact: copy an uploaded
// installer to the server and run it.
func deployArtifactHandler(d *artifacts.Deployer) jobs.Handler {
	return func(ctx context.Context, job model.Job, env *jobs.Env) (any, error) {
		var p artifacts.DeployParams
		if err := json.Unmarshal(job.Params, &p); err != nil || p.ArtifactID == 0 {
			return nil, fmt.Errorf("bad deploy_artifact params: %v", err)
		}
		a, _, err := d.Store.Get(ctx, p.ArtifactID)
		if err != nil {
			return nil, fmt.Errorf("artifact %d: %w", p.ArtifactID, err)
		}
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
		t, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		// Stream: show the installer's output live in the job log.
		if err := d.RunDeploy(ctx, env.Stream(t), srv, a, env.Output); err != nil {
			return nil, err
		}
		return map[string]any{"artifact_id": a.ID, "name": a.Name, "version": a.Version}, nil
	}
}

// discoveryScanHandler runs discovery.JobKind: walk the server's file
// system for the chosen definitions and store what was found.
func discoveryScanHandler(sc *discovery.Scanner) jobs.Handler {
	return func(ctx context.Context, job model.Job, env *jobs.Env) (any, error) {
		var p discovery.JobParams
		if err := json.Unmarshal(job.Params, &p); err != nil || len(p.DefinitionIDs) == 0 {
			return nil, fmt.Errorf("bad discovery_scan params: %v", err)
		}
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
		t, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		return sc.Run(ctx, t, srv, job.ID, p, env.Output)
	}
}

// directScanHandler runs directscan.JobKind: find a server's updates from
// vendor data (repository index, or Microsoft's offline scan package).
func directScanHandler(sc *directscan.Scanner) jobs.Handler {
	return func(ctx context.Context, job model.Job, env *jobs.Env) (any, error) {
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
		t, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		res, err := sc.Run(ctx, t, srv, job.ID, env.Output)
		if err != nil {
			return nil, err
		}
		return map[string]any{"source": res.Source, "updates": len(res.Updates)}, nil
	}
}

// deploymentInstalls reports what a deployment installed, for "save as
// baseline": the installed updates in each finished server's install job.
type deploymentInstalls struct {
	repo deploy.Repo
	st   *store.PG
}

func (d deploymentInstalls) InstalledByDeployment(ctx context.Context, id int64) ([]model.Update, error) {
	dep, err := d.repo.GetDeployment(ctx, id)
	if err != nil {
		return nil, err
	}
	var out []model.Update
	for _, sr := range dep.Servers {
		if sr.InstallJobID != nil {
			out = append(out, d.jobInstalls(ctx, *sr.InstallJobID)...)
		}
	}
	return out, nil
}

// jobInstalls is what one successful install job installed.
func (d deploymentInstalls) jobInstalls(ctx context.Context, id int64) []model.Update {
	j, err := d.st.GetJob(ctx, id)
	if err != nil || j.Status != model.JobSucceeded {
		return nil
	}
	var res struct {
		Install struct {
			Installed []model.Update `json:"installed"`
		} `json:"install"`
	}
	if json.Unmarshal(j.Result, &res) != nil {
		return nil
	}
	return res.Install.Installed
}

// patched returns, per server a deployment finished, what it installed there
// (nothing, for a server that was only rebooted or already up to date).
func (d deploymentInstalls) patched(ctx context.Context, id int64) (map[int64][]model.Update, error) {
	dep, err := d.repo.GetDeployment(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[int64][]model.Update{}
	for _, sr := range dep.Servers {
		if sr.Stage != deploy.StageDone {
			continue
		}
		out[sr.ServerID] = nil
		for _, job := range []*int64{sr.InstallJobID, sr.CatchUpJobID} {
			if job != nil {
				out[sr.ServerID] = append(out[sr.ServerID], d.jobInstalls(ctx, *job)...)
			}
		}
	}
	return out, nil
}

// patchCacheAdapter lets the jobs package use the baseline patch cache.
type patchCacheAdapter struct{ c *baseline.Cache }

func (p patchCacheAdapter) Has(ctx context.Context, sha string) (bool, error) {
	return p.c.Has(ctx, sha)
}
func (p patchCacheAdapter) Store(ctx context.Context, f jobs.CacheFile, r io.Reader) error {
	return p.c.Put(ctx, toCacheFile(f), r)
}
func (p patchCacheAdapter) Open(ctx context.Context, sha string) (io.ReadCloser, error) {
	return p.c.Open(ctx, sha)
}
func (p patchCacheAdapter) Ref(ctx context.Context, id int64, rev int, fs []jobs.CacheFile) error {
	out := make([]baseline.CacheFile, len(fs))
	for i, f := range fs {
		out[i] = toCacheFile(f)
	}
	return p.c.Ref(ctx, id, rev, out)
}
func (p patchCacheAdapter) Staged(ctx context.Context, server, id int64, rev, total, done int, failures []string) error {
	return p.c.SetStaged(ctx, server, id, rev, total, done, failures)
}

func toCacheFile(f jobs.CacheFile) baseline.CacheFile {
	return baseline.CacheFile{SHA256: f.SHA256, Name: f.Name, Package: f.Package, Version: f.Version, Arch: f.Arch, Size: f.Size}
}

// deploymentPublisher publishes after a successful deployment: to tracking
// baselines the level of their sources when one of them was patched, and to
// baselines that name a target group as their source what was installed.
type deploymentPublisher struct {
	inst deploymentInstalls
	svc  *baseline.Service
	log  *slog.Logger
}

func (p deploymentPublisher) Succeeded(ctx context.Context, d deploy.Deployment) {
	ctx = context.WithoutCancel(ctx)
	patched, err := p.inst.patched(ctx, d.ID)
	if err != nil {
		p.log.Warn("baseline publish: reading the deployment", "deployment", d.ID, "err", err)
		return
	}
	pub, err := p.svc.PublishTracking(ctx, d.ID, patched)
	if err != nil {
		p.log.Warn("baseline publish: tracking", "deployment", d.ID, "err", err)
	}
	if len(d.Plan.TargetGroupIDs) > 0 {
		ups, err := p.inst.InstalledByDeployment(ctx, d.ID)
		if err != nil {
			p.log.Warn("baseline publish: reading installs", "deployment", d.ID, "err", err)
			return
		}
		more, err := p.svc.PublishFromDeployment(ctx, d.ID, d.Plan.TargetGroupIDs, ups)
		if err != nil {
			p.log.Warn("baseline publish", "deployment", d.ID, "err", err)
		}
		pub = append(pub, more...)
	}
	for _, x := range pub {
		p.log.Info("baseline revision published", "deployment", d.ID, "baseline", x.BaselineID, "rev", x.Rev, "approved", x.Approved)
	}
}

// sshCASetup implements sshca.API.Setup: sign in to a server over SSH with
// its own credential, answer sudo with a password (the credential's, or
// one typed for this run and never stored) and run the host setup script.
// This is the one step that cannot use a certificate, because the server does
// not trust the CA yet.
func (c *connector) sshCASetup(svc *sshca.Service, publicURL, pin string) func(context.Context, int64, sshca.SetupOptions, string) (string, error) {
	return func(ctx context.Context, serverID int64, o sshca.SetupOptions, sudoPassword string) (string, error) {
		return c.setupLinux(ctx, svc, publicURL, pin, serverID, o, sudoPassword, nil)
	}
}

// setupLinux runs the host setup script. With login set, that one-time
// account signs in instead of the server's credential, and its password
// answers sudo.
func (c *connector) setupLinux(ctx context.Context, svc *sshca.Service, publicURL, pin string, serverID int64, o sshca.SetupOptions, sudoPassword string, login *bootstrap.Login) (string, error) {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return "", err
	}
	srv.Transports = []string{string(transport.SSH)}
	tr, err := c.connectServerAs(ctx, srv, func(cred *model.Credential, sec *model.Secret) error {
		if login != nil {
			*cred, *sec = model.Credential{Name: "one-time login", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword, Username: login.Username, Sudo: true, SudoPassword: true},
				model.Secret{Password: login.Password}
			return nil
		}
		if cred.SSHAuth == "" {
			return errors.New("the server has no credential to sign in with")
		}
		cred.Sudo, cred.SudoPassword = true, true
		if sudoPassword != "" {
			sec.SudoPassword = sudoPassword
		}
		if sec.SudoPassword == "" && sec.Password == "" {
			return fmt.Errorf("credential %q has no password for sudo: type the sudo password", cred.Name)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	defer tr.Close()
	o.PublicURL, o.TLSPin = publicURL, pin
	return svc.SetupServer(ctx, tr, o)
}

// bootstrapWindows runs the remote access tool on a Windows server with a
// one-time login (or the server's credential), through WinRM, SSH or, when
// neither works yet, RPC.
func (c *connector) bootstrapWindows(ctx context.Context, serverID int64, o winaccess.Options, login *bootstrap.Login) (winaccess.Report, error) {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return winaccess.Report{}, err
	}
	dial := srv
	dial.Transports = append([]string(nil), srv.Transports...)
	if !slices.Contains(dial.Transports, string(transport.RPC)) {
		dial.Transports = append(dial.Transports, string(transport.RPC))
	}
	tr, err := c.connectServerAs(ctx, dial, func(cred *model.Credential, sec *model.Secret) error {
		if login != nil {
			*cred, *sec = model.Credential{Name: "one-time login", AccountType: model.AccountWindowsLocal, SSHAuth: model.SSHAuthPassword, WindowsAuth: model.WindowsNTLM, Username: login.Username},
				model.Secret{Password: login.Password}
		}
		return nil
	})
	if err != nil {
		return winaccess.Report{}, fmt.Errorf("cannot reach the server by any transport, not even RPC (SMB 445): %w", err)
	}
	defer tr.Close()
	return winaccess.Runner{}.Run(ctx, tr, o)
}

// certServer is srv as Patchwright would use it with a certificate
// credential: SSH only, on the default port unless SSH was already first.
func certServer(srv model.Server, credID int64) model.Server {
	if len(srv.Transports) == 0 || srv.Transports[0] != string(transport.SSH) {
		srv.Port = 0
	}
	srv.Transports = []string{string(transport.SSH)}
	srv.CredentialID = &credID
	return srv
}

// verifyCert signs in with the certificate credential and, on Linux, checks
// that sudo works.
func (c *connector) verifyCert(ctx context.Context, serverID, credID int64) error {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return err
	}
	tr, err := c.connectServer(ctx, certServer(srv, credID))
	if err != nil {
		return err
	}
	defer tr.Close()
	if srv.OSFamily != "linux" {
		return nil
	}
	cred, err := c.store.GetCredential(ctx, credID)
	if err != nil || !cred.Sudo {
		return err
	}
	res, err := tr.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true, Script: "id -u", Timeout: time.Minute})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "0" {
		return fmt.Errorf("signed in, but sudo does not work: %s", strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// applyCert points the server at the certificate credential over SSH.
func (c *connector) applyCert(ctx context.Context, serverID, credID int64) error {
	srv, err := c.store.GetServer(ctx, serverID)
	if err != nil {
		return err
	}
	srv = certServer(srv, credID)
	srv.GroupIDs = nil // leave group membership alone
	_, err = c.store.UpdateServer(ctx, srv)
	return err
}
