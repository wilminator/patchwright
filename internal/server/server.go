// Package server assembles every Patchwright subsystem into one running
// process. It is the only package that imports (almost) all the others:
// each subsystem was written against small interfaces, and this is where
// those interfaces meet their real implementations.
//
// Read New from top to bottom to see the start-up order, and Run for which
// goroutines each role starts and how they stop.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	agentdeploy "github.com/wilminator/patchwright/internal/agent/deploy"
	"github.com/wilminator/patchwright/internal/agentmgmt"
	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/baseline"
	"github.com/wilminator/patchwright/internal/bootstrap"
	"github.com/wilminator/patchwright/internal/callback"
	"github.com/wilminator/patchwright/internal/catalog"
	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/credrotate"
	"github.com/wilminator/patchwright/internal/cveindex"
	"github.com/wilminator/patchwright/internal/deploy"
	"github.com/wilminator/patchwright/internal/directscan"
	"github.com/wilminator/patchwright/internal/discovery"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/repoindex"
	"github.com/wilminator/patchwright/internal/reports"
	"github.com/wilminator/patchwright/internal/settings"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/snapshot/hyperv"
	"github.com/wilminator/patchwright/internal/snapshot/kvm"
	"github.com/wilminator/patchwright/internal/snapshot/ossnap"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport/connect"
	"github.com/wilminator/patchwright/internal/vault"
	"github.com/wilminator/patchwright/internal/version"
	"github.com/wilminator/patchwright/internal/winaccess"
	"github.com/wilminator/patchwright/internal/winrmhttps"
	"github.com/wilminator/patchwright/internal/winupdate"
	"github.com/wilminator/patchwright/internal/winupdate/mucatalog"
	"github.com/wilminator/patchwright/web"

	// Blank imports register plug-ins with their package's registry:
	// snapshot providers (vmware, nutanix, aws, azure, hyperv, kvm, truenas) and import sources
	// (ad + clouds). Without them the kinds exist in the API but fail with
	// "unknown kind" at run time.
	_ "github.com/wilminator/patchwright/internal/importer/all"
	_ "github.com/wilminator/patchwright/internal/snapshot/all"
)

// Roles says which parts of Patchwright this process runs
// (docs/architecture.md §2). The all-in-one default runs all three.
type Roles struct {
	Server  bool // REST API, web UI, authentication
	Worker  bool // runs jobs, deployments, schedules, snapshot pruning, import syncs
	Gateway bool // accepts agent tunnels on the gateway port
}

// ParseRoles parses "server,worker,gateway" (any subset, any order).
func ParseRoles(s string) (Roles, error) {
	var r Roles
	for _, p := range strings.Split(s, ",") {
		switch strings.TrimSpace(p) {
		case "server":
			r.Server = true
		case "worker":
			r.Worker = true
		case "gateway":
			r.Gateway = true
		case "":
		default:
			return r, fmt.Errorf("unknown role %q (want server, worker, gateway)", p)
		}
	}
	if r == (Roles{}) {
		return r, errors.New("no roles given")
	}
	return r, nil
}

func (r Roles) String() string {
	var out []string
	if r.Server {
		out = append(out, "server")
	}
	if r.Worker {
		out = append(out, "worker")
	}
	if r.Gateway {
		out = append(out, "gateway")
	}
	return strings.Join(out, ",")
}

// Options are the parts of start-up that tests (and only tests) override.
type Options struct {
	Roles  Roles
	Logger *slog.Logger
	// Listener / GatewayListener replace listening on cfg.Listen /
	// cfg.Gateway.Listen (tests pass 127.0.0.1:0 listeners).
	Listener        net.Listener
	GatewayListener net.Listener
	// WebFS replaces the embedded UI (the files of web/dist).
	WebFS fs.FS
	// ShutdownTimeout bounds graceful shutdown. Default 25s, a little less
	// than the 30s stop_grace_period in deploy/compose.yaml.
	ShutdownTimeout time.Duration
}

// App is one assembled Patchwright process.
type App struct {
	repoSync     *repoindex.Service // syncs vendor repositories (patch downloader)
	cveSync      *cveindex.Service  // refreshes imported CVE data (patch downloader)
	purgeBundles func(ctx context.Context)

	webCert *pki.FileCertificate // UI/API certificate (server role)
	cfg     *config.Config
	opts    Options
	log     *slog.Logger
	roles   Roles

	Store  *store.PG
	Runner *jobs.Runner
	Auth   *auth.Service

	gw        *gateway.Gateway // nil unless the gateway role runs
	orch      *deploy.Orchestrator
	scheduler *deploy.Scheduler
	snapshots *snapshot.Service
	importer  *importer.Service
	credRot   *credrotate.Service
	sshCA     *sshca.Service
	muImport  *winupdate.Importer
	handler   http.Handler

	// BootstrapPassword is the generated first-admin password, when this
	// start created the admin and no password was configured. Empty
	// otherwise. It is logged once by New.
	BootstrapPassword string
}

// New connects to the database, migrates it, and builds every component.
// It starts nothing; call Run.
func New(ctx context.Context, cfg *config.Config, opts Options) (_ *App, err error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = 25 * time.Second
	}
	a := &App{cfg: cfg, opts: opts, log: opts.Logger, roles: opts.Roles}

	// 1. Database: connect, then bring every package's schema up to date.
	// Every replica migrates on start; goose and River lock, so that is safe.
	dsn, err := cfg.DSN()
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, err
	}
	a.Store = st
	defer func() {
		if err != nil {
			st.Close()
		}
	}()
	if err := Migrate(ctx, st); err != nil {
		return nil, err
	}
	pool := st.Pool()

	// 2. Vault: the key ring decrypts with any configured key and encrypts
	// with the current one (see vault/keyring.go for rotation).
	ring, err := cfg.KeyRing(ctx)
	if err != nil {
		return nil, err
	}
	sealer := vault.New(ring)
	a.log.Info("vault ready", "key_id", ring.CurrentKeyID(), "kms", cfg.KMS.Provider, "previous_key", len(cfg.PreviousMasterKey) > 0, "previous_kms", cfg.KMS.Previous)

	// 3. Authentication, and the first admin account on an empty database.
	a.Auth, err = auth.New(st, auth.Config{
		PublicURL:              cfg.PublicURL,
		CookieSecure:           cfg.CookieSecure(),
		CookieKey:              cfg.CookieKey,
		BootstrapAdminPassword: cfg.AdminPassword,
		OIDC: auth.OIDCConfig{
			Issuer:       cfg.OIDC.Issuer,
			ClientID:     cfg.OIDC.ClientID,
			ClientSecret: cfg.OIDC.ClientSecret,
			RedirectURL:  cfg.PublicURL + "/api/v1/auth/oidc/callback",
			RoleClaim:    cfg.OIDC.RoleClaim,
			DisplayName:  cfg.OIDC.DisplayName,
		},
	})
	if err != nil {
		return nil, err
	}
	if a.BootstrapPassword, err = a.Auth.Bootstrap(ctx); err != nil {
		return nil, err
	}
	if a.BootstrapPassword != "" {
		// Shown exactly once. It is the only way in on a fresh install
		// without PATCHWRIGHT_ADMIN_PASSWORD; `patchwright
		// reset-admin-password` recovers if it is lost.
		a.log.Warn("created the first admin account; change this password after logging in",
			"username", "admin", "password", a.BootstrapPassword)
	}

	// 4. Agent registry and the gateway CA. The CA is created on the
	// first start of any role, so install commands (server role) and
	// deploy_agent (worker role) can show its fingerprint even before a
	// gateway process has run.
	agents := agentmgmt.NewPG(pool)
	ca, err := agents.LoadOrCreateCA(ctx, sealer, "Patchwright agent CA")
	if err != nil {
		return nil, fmt.Errorf("gateway CA: %w", err)
	}
	if a.roles.Gateway {
		// The gateway's certificate lists every configured address. Agents
		// do not check it (they pin the CA, see agent.pinnedTLS), but other
		// TLS tooling pointed at the gateway does. "srv:" entries name a
		// DNS domain, not this host, and are left out.
		hosts := []string{"localhost", "127.0.0.1"}
		for _, addr := range cfg.Gateway.PublicAddrs() {
			if _, isSRV := agentproto.SRVDomain(addr); isSRV {
				continue
			}
			if h, _, err := net.SplitHostPort(addr); err == nil && h != "" && !slices.Contains(hosts, h) {
				hosts = append([]string{h}, hosts...)
			}
		}
		for _, w := range cfg.GatewayAddrWarnings(loopbackOrResolvesLocal) {
			a.log.Warn(w)
		}
		for _, w := range srvWarnings(cfg.Gateway.PublicAddrs()) {
			a.log.Warn(w)
		}
		defaults := cfg.Gateway.PublicAddrs()
		a.gw, err = gateway.New(gateway.Config{
			Addr:              cfg.Gateway.Listen,
			CA:                ca,
			Hostnames:         hosts,
			Store:             agents,
			DownloadDir:       cfg.AgentDownloadDir,
			AgentCertValidity: cfg.Gateway.AgentCertValidity,
			ExpiredCertGrace:  cfg.Gateway.ExpiredCertGrace,
			// The list connected agents are kept in sync with: what an
			// admin stored, else the configuration (see agentmgmt).
			DefaultServers: func(ctx context.Context) ([]string, error) {
				list, err := agents.GatewayServers(ctx)
				if errors.Is(err, store.ErrNotFound) || (err == nil && len(list) == 0) {
					return defaults, nil
				}
				return list, err
			},
			Logger: a.log.With("component", "gateway"),
		})
		if err != nil {
			return nil, err
		}
	}

	// 5. The job runner. Without the worker role it is insert-only: the
	// API can enqueue and cancel, and a worker process elsewhere runs them.
	connect.KerberosConfig = cfg.Krb5Conf
	d := &dialer{gw: a.gw, agents: agents}
	workers := 0
	if a.roles.Worker {
		workers = cfg.Workers
	}
	// Windows update source settings (device config, or bypass WSUS for
	// Microsoft Update / Windows Update) are read by scan and install jobs.
	wu := &winupdate.Store{DB: pool}
	// Opt-in "server is back" callback for reboots (docs/reboot-callback.md).
	// The script pins the generated self-signed certificate (same as the
	// agent install scripts); an admin-supplied or installed certificate is
	// trusted by the OS.
	cbSvc := &callback.Service{DB: pool, PublicURL: cfg.PublicURL, Pin: func() callback.Pin {
		p := webPin(cfg)
		return callback.Pin{SPKI: p.SPKI, CertSHA256: p.CertSHA256}
	}}
	appSettings := &settings.Store{DB: pool}
	a.purgeBundles = func(ctx context.Context) {
		cur, err := appSettings.Get(ctx)
		if err != nil || cur.ErrorBundles.RetentionDays <= 0 {
			return
		}
		cut := time.Now().Add(-time.Duration(cur.ErrorBundles.RetentionDays) * 24 * time.Hour)
		if n, err := st.DeleteJobDiagnosticsBefore(ctx, cut); err != nil && ctx.Err() == nil {
			a.log.Warn("purge expired error bundles", "err", err)
		} else if n > 0 {
			a.log.Info("purged expired error bundle captures", "count", n)
		}
	}
	// SSH certificate authority: signs the short-lived certificates that
	// ssh_cert credentials sign in with (internal/sshca).
	a.sshCA = &sshca.Service{Store: sshca.NewPG(pool), Sealer: sealer, Audit: st.Audit, Log: a.log.With("component", "sshca")}
	a.Runner, err = jobs.New(jobs.Config{
		CertIssuer: a.sshCA.IssueFor,
		CaptureEnabled: func(ctx context.Context) bool {
			cur, err := appSettings.Get(ctx)
			return err != nil || cur.ErrorBundles.Enabled
		},
		Callbacks:            cbSvc,
		AgentBoot:            agents.BootReport,
		Pool:                 pool,
		Store:                st,
		Sealer:               sealer,
		Dial:                 d.Dial,
		Detect:               detectOS,
		Workers:              workers,
		RebootTimeout:        cfg.RebootTimeout,
		RebootTimeoutWindows: cfg.RebootTimeoutWindows,
		Logger:               a.log.With("component", "jobs"),
		WindowsUpdate:        &winupdate.Service{Store: wu},
	})
	if err != nil {
		return nil, err
	}

	// 6. Job kinds from other packages (scan/install/reboot are built in).
	cat := catalog.NewStore(pool)
	latest := &catalog.LatestService{Store: cat, Fetcher: &catalog.Fetcher{GitHubToken: cfg.GitHubToken}}
	a.Runner.Register(model.JobAppCheck, appCheckHandler(&catalog.Checker{Store: cat, Latest: latest}))

	disc := discovery.NewStore(pool)
	repoSvc := &repoindex.Service{Store: repoindex.NewStore(pool), Log: a.log.With("component", "repoindex")}
	a.repoSync = repoSvc
	dsStore := &directscan.Store{DB: pool}
	a.Runner.Register(directscan.JobKind, directScanHandler(&directscan.Scanner{Store: dsStore, Repos: repoSvc,
		ListPackages: st.ListPackages, CVEs: cveindex.NewStore(pool), CabDir: scanCabDir(cfg.ArtifactDir)}))
	a.Runner.Register(discovery.JobKind, discoveryScanHandler(&discovery.Scanner{Store: disc}))

	artStore := artifacts.NewStore(pool)
	artStorage := &artifacts.LocalDir{Dir: cfg.ArtifactDir}
	a.Runner.Register(model.JobDeployArtifact, deployArtifactHandler(&artifacts.Deployer{Store: artStore, Storage: artStorage}))
	// Microsoft Update Catalog imports land in the same artifact store, so
	// an imported .msu deploys like any uploaded package.
	a.muImport = &winupdate.Importer{Store: wu, Catalog: mucatalog.NewClient(cfg.MicrosoftCatalogURL),
		Artifacts: artStore, Storage: artStorage, Log: a.log.With("component", "mu-catalog")}

	var agentGW agentmgmt.Gateway // stays a nil interface without a gateway
	if a.gw != nil {
		agentGW = a.gw
	}
	// gMSA profiles for the agent's Windows service account. The deploy
	// and remove jobs add hosts to / take them out of its hosts group.
	gmsaSvc := &gmsa.Service{
		Store: gmsa.NewPG(pool),
		Credential: func(ctx context.Context, id int64) (string, string, error) {
			c, err := st.GetCredential(ctx, id)
			if err != nil {
				return "", "", fmt.Errorf("credential %d: %w", id, err)
			}
			ct, wk, err := st.GetCredentialSecret(ctx, id)
			if err != nil {
				return "", "", err
			}
			sec, err := vault.OpenSecret(ctx, sealer, ct, wk)
			if err != nil {
				return "", "", err
			}
			if sec.Password == "" {
				return "", "", fmt.Errorf("credential %q has no password (an LDAP simple bind needs one)", c.Name)
			}
			return c.Username, sec.Password, nil
		},
		GetServer: st.GetServer,
		Audit:     st.Audit,
		Log:       a.log.With("component", "gmsa"),
	}
	// Rotation of stored domain account passwords (the account changes its
	// own password; see internal/credrotate).
	a.credRot = &credrotate.Service{
		Store:         credrotate.NewPG(pool),
		Sealer:        sealer,
		GetCredential: st.GetCredential,
		GetSecret:     st.GetCredentialSecret,
		Audit:         st.Audit,
		Log:           a.log.With("component", "credrotate"),
	}
	if a.roles.Server {
		if a.webCert, err = setupWebTLS(cfg); err != nil {
			return nil, fmt.Errorf("web TLS: %w", err)
		}
	}
	mgr := agentmgmt.New(agentmgmt.Config{
		DownloadPin:         func() agentdeploy.TLSPin { return webPin(cfg) },
		Store:               agents,
		Core:                st,
		Gateway:             agentGW,
		GatewayAddrs:        cfg.Gateway.PublicAddrs(),
		DownloadBaseURL:     cfg.PublicURL,
		AgentDownloadDir:    cfg.AgentDownloadDir,
		ServerVersion:       version.Version,
		AllowUnsignedAgents: cfg.AllowUnsignedAgents,
		GMSA:                gmsaSvc,
		Logger:              a.log.With("component", "agentmgmt"),
	})
	mgr.RegisterJobs(a.Runner)

	// 7. Snapshots, deployments, imports.
	// conn opens a transport to a managed server. Deployment validation
	// and the OS-level snapshot provider (which runs snapper/LVM/System
	// Restore on the server itself) both use it.
	conn := &connector{store: st, sealer: sealer, dial: d.Dial, certs: a.sshCA.IssueFor}
	a.snapshots = &snapshot.Service{Store: snapshot.NewPG(pool), Servers: st, Sealer: sealer, Auditor: st,
		NewProvider: ossnap.WithConnector(snapshot.New, conn),
		Log:         a.log.With("component", "snapshot")}
	// Hyper-V providers reach the Hyper-V host through a managed server's
	// transport. Package-level because snapshot provider constructors take
	// no runtime dependencies; every process wires the same thing.
	hyperv.SetConnector(hypervConnector(&connector{store: st, sealer: sealer, dial: d.Dial, certs: a.sshCA.IssueFor}))
	// KVM/libvirt providers run virsh on the KVM host the same way.
	kvm.SetConnector(kvmConnector(&connector{store: st, sealer: sealer, dial: d.Dial, certs: a.sshCA.IssueFor}))
	repo := deploy.NewPG(pool) // also the advisory Locker
	blStore := baseline.NewStore(pool)
	patchCache := &baseline.Cache{Store: blStore, Storage: artStorage, MaxBytes: int64(cfg.PatchCacheMaxMB) << 20, KeepRevisions: cfg.PatchCacheKeepRevisions}
	a.Runner.SetPatchCache(patchCacheAdapter{patchCache})
	bl := &baseline.Service{Store: blStore, Servers: st, Enqueue: a.Runner.Enqueue, CacheEnabled: true}
	a.Runner.SetNativeLocks(bl)
	validator := &deploy.Validator{Connector: conn, Scripts: repo, Overrides: repo}
	a.orch = &deploy.Orchestrator{
		Baselines: bl,
		Publisher: deploymentPublisher{inst: deploymentInstalls{repo: repo, st: st}, svc: bl, log: a.log.With("component", "baseline")},
		Repo:      repo,
		Locker:    repo,
		Jobs:      jobWaiter{Runner: a.Runner, store: st},
		Snapshots: snapshotter{svc: a.snapshots, conn: conn},
		Inventory: st,
		Validator: validator,
		Log:       a.log.With("component", "deploy"),
	}
	a.scheduler = &deploy.Scheduler{Repo: repo, Starter: a.orch, Locker: repo, Log: a.log.With("component", "deploy-scheduler")}
	a.importer = &importer.Service{Store: importer.NewPG(pool), Core: st, Snapshots: snapshot.NewPG(pool), Sealer: sealer,
		Log: a.log.With("component", "importer")}

	// Built-in drain/capture/validation/resume scripts (idempotent upsert).
	if err := deploy.SeedBuiltinScripts(ctx, repo); err != nil {
		return nil, err
	}

	// Built-in app catalog definitions (idempotent upsert).
	if err := cat.SeedBuiltins(ctx); err != nil {
		return nil, fmt.Errorf("seed app catalog: %w", err)
	}

	// Built-in discovery definitions (idempotent upsert).
	if err := disc.SeedBuiltins(ctx); err != nil {
		return nil, fmt.Errorf("seed discovery catalog: %w", err)
	}

	// 8. HTTP: one mux with every package's routes.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, version.Version)
	})
	a.Auth.Routes(mux)
	if a.webCert != nil {
		(&certDeploy{cfg: cfg, cert: a.webCert, audit: func(r *http.Request, action string, d any) {
			if err := st.Audit(r.Context(), auditEntry(r, action, d)); err != nil {
				a.log.Error("audit failed", "action", action, "err", err)
			}
		}}).routes(mux)
	}
	api.New(api.Deps{Store: st, Sealer: sealer, Jobs: a.Runner, Logger: a.log.With("component", "api"),
		AfterSecretSet: a.credRot.OnSecretSubmitted,
		BundleRetentionDays: func(ctx context.Context) int {
			cur, err := appSettings.Get(ctx)
			if err != nil {
				return 0
			}
			return cur.ErrorBundles.RetentionDays
		}}).Routes(mux)
	(&catalog.API{Store: cat, Latest: latest, ServerLookup: st.GetServer, Enqueue: a.Runner.Enqueue, Audit: st.Audit}).Routes(mux)
	(&discovery.API{Store: disc, CVE: &discovery.CVEService{Store: disc,
		Feed: &discovery.Feed{NVDURL: cfg.NVDURL, KEVURL: cfg.KEVURL, APIKey: cfg.NVDAPIKey, Log: io.Discard}}, ServerLookup: st.GetServer, Enqueue: a.Runner.Enqueue, Audit: st.Audit,
		ListServers: func(ctx context.Context) ([]model.Server, error) { return st.ListServers(ctx, store.ServerFilter{}) }}).Routes(mux)
	(&repoindex.API{Svc: repoSvc, ServerLookup: st.GetServer, ListPackages: st.ListPackages, Audit: st.Audit, Cache: patchCacheAdapter{patchCache}, Enqueue: a.Runner.Enqueue,
		Background: func(f func(context.Context)) {
			goCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			go func() { defer cancel(); f(goCtx) }()
		}}).Routes(mux)
	a.cveSync = &cveindex.Service{Store: cveindex.NewStore(pool), Log: a.log.With("component", "cveindex")}
	(&cveindex.API{Svc: a.cveSync,
		ServerLookup: st.GetServer, ListPackages: st.ListPackages}).Routes(mux)
	(&directscan.API{Store: dsStore, ServerLookup: st.GetServer, Enqueue: a.Runner.Enqueue}).Routes(mux)
	(&artifacts.API{Store: artStore, Storage: artStorage, ServerLookup: st.GetServer, Enqueue: a.Runner.Enqueue, Audit: st.Audit}).Routes(mux)
	cbSvc.Routes(mux)
	(&callback.API{S: cbSvc, Audit: st.Audit, ServerLookup: st.GetServer}).Routes(mux)
	(&settings.API{Store: appSettings, Audit: st.Audit}).Routes(mux)
	(&winupdate.API{Store: wu, Importer: a.muImport, ServerLookup: st.GetServer, Audit: st.Audit}).Routes(mux)
	(&deploy.Handler{Repo: repo, Params: repo, Tester: validator, Orch: a.orch, Inventory: st, Audit: st, JobProgress: st.GetJobProgress, Log: a.log.With("component", "deploy-api")}).Routes(mux)
	(&reports.Handler{DB: pool, History: st, Log: a.log.With("component", "reports")}).Routes(mux)
	(&baseline.API{Svc: bl, Cache: patchCache, Deployments: deploymentInstalls{repo: repo, st: st}, Audit: st.Audit}).Routes(mux)
	a.snapshots.Routes(mux)
	(&ossnap.API{Snapshots: a.snapshots, Conn: conn}).Routes(mux)
	(&winrmhttps.API{Servers: st, Conn: conn, Audit: st.Audit}).Routes(mux)
	bsConn := &connector{store: st, sealer: sealer, dial: d.Dial, certs: a.sshCA.IssueFor}
	(&bootstrap.API{S: &bootstrap.Service{
		GetServer: st.GetServer, GetCredential: st.GetCredential, CAKeys: a.sshCA.TrustedKeys, Audit: st.Audit,
		Linux: func(ctx context.Context, id int64, o sshca.SetupOptions, l *bootstrap.Login) (string, error) {
			return bsConn.setupLinux(ctx, a.sshCA, cfg.PublicURL, webPin(cfg).SPKI, id, o, "", l)
		},
		Windows: bsConn.bootstrapWindows, Verify: bsConn.verifyCert, Apply: bsConn.applyCert,
	}}).Routes(mux)
	(&winaccess.API{Servers: st, Conn: conn, Audit: st.Audit, CAKeys: a.sshCA.TrustedKeys}).Routes(mux)
	a.importer.Routes(mux)
	(&agentmgmt.API{M: mgr, Enqueue: a.Runner.Enqueue}).Routes(mux)
	(&gmsa.API{S: gmsaSvc}).Routes(mux)
	(&credrotate.API{S: a.credRot}).Routes(mux)
	(&sshca.API{S: a.sshCA, PublicURL: cfg.PublicURL,
		Setup: (&connector{store: st, sealer: sealer, dial: d.Dial, certs: a.sshCA.IssueFor}).sshCASetup(a.sshCA, cfg.PublicURL, webPin(cfg).SPKI)}).Routes(mux)
	// Agent binaries are also served here, on the publicly trusted HTTPS
	// port, which is where deploy scripts download them from.
	mux.Handle("GET "+agentproto.PathDownload+"{os}/{arch}", gateway.DownloadHandler(cfg.AgentDownloadDir))
	// Anything else under /api/ is a JSON 404, never the SPA's HTML.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	webFS := opts.WebFS
	if webFS == nil {
		if webFS, err = fs.Sub(web.Dist, "dist"); err != nil {
			return nil, err
		}
	}
	mux.Handle("/", spaHandler(webFS))
	// The auth middleware runs first for every request: it turns the
	// session cookie into a Principal (or none) and enforces the CSRF
	// header on state-changing requests; each route decides what role it
	// needs.
	a.handler = securityHeaders(a.Auth.Middleware(mux))
	return a, nil
}

// securityHeaders adds headers that cost nothing and close common holes:
// no MIME sniffing, no framing (clickjacking), no full URLs in Referer.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		// frame-ancestors is the modern form of X-Frame-Options; the rest
		// stop injected <base>/<form>/<object> tricks without restricting
		// the scripts and styles the web app itself loads.
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// Handler is the complete HTTP handler (for tests and embedding).
func (a *App) Handler() http.Handler { return a.handler }

// Close releases the database pool. Run does not call it, so a caller can
// still use Store after Run returns.
func (a *App) Close() { a.Store.Close() }

// Run starts the goroutines of the enabled roles and blocks until ctx is
// cancelled (SIGTERM) or a listener fails, then shuts down gracefully.
//
//	server:  HTTP listener; expired-session cleanup
//	worker:  River job workers; deployment orchestrator and scheduler;
//	         snapshot pruner; import source scheduler
//	gateway: agent gateway listener
//
// The background loops run in the worker role so that scaling the API
// (server role) never multiplies them; those that must not run twice at
// once take Postgres locks anyway (deploy scheduler, import claims).
func (a *App) Run(ctx context.Context) error {
	a.log.Info("starting patchwright", "version", version.Version, "roles", a.roles.String())
	errc := make(chan error, 3)
	var bg sync.WaitGroup
	// bgCtx is cancelled by shutdown rather than tied directly to ctx, so
	// the order in which things stop is decided below, not by a race.
	bgCtx, stopBG := context.WithCancel(context.WithoutCancel(ctx))
	defer stopBG()
	goBG := func(f func(context.Context)) {
		bg.Add(1)
		go func() { defer bg.Done(); f(bgCtx) }()
	}

	if a.roles.Worker {
		if err := a.Runner.Start(bgCtx); err != nil {
			return fmt.Errorf("start job workers: %w", err)
		}
		goBG(a.orch.Run)
		goBG(a.scheduler.Run)
		goBG(func(c context.Context) { a.repoSync.Run(c, 24*time.Hour) })
		goBG(func(c context.Context) { a.cveSync.Run(c, 24*time.Hour) })
		goBG(func(c context.Context) { a.snapshots.RunPruner(c, 15*time.Minute) })
		goBG(func(c context.Context) { a.importer.RunScheduler(c, time.Minute) })
		goBG(func(c context.Context) { a.credRot.RunScheduler(c, time.Minute) })
		goBG(func(c context.Context) { a.sshCA.RunScheduler(c, 5*time.Minute) })
	}

	var gwDone chan struct{}
	gwCtx, stopGW := context.WithCancel(context.WithoutCancel(ctx))
	defer stopGW()
	if a.gw != nil {
		ln := a.opts.GatewayListener
		if ln == nil {
			var err error
			if ln, err = net.Listen("tcp", a.cfg.Gateway.Listen); err != nil {
				return fmt.Errorf("gateway listen: %w", err)
			}
		}
		a.log.Info("gateway listening", "addr", ln.Addr().String(), "ca_fingerprint", a.gw.CAFingerprint())
		gwDone = make(chan struct{})
		go func() {
			defer close(gwDone)
			if err := a.gw.Serve(gwCtx, ln); err != nil && gwCtx.Err() == nil {
				errc <- fmt.Errorf("gateway: %w", err)
			}
		}()
	}

	var srv *http.Server
	if a.roles.Server {
		goBG(a.sessionCleanup)
		goBG(a.dynamicGroups)
		ln := a.opts.Listener
		if ln == nil {
			var err error
			if ln, err = net.Listen("tcp", a.cfg.Listen); err != nil {
				return fmt.Errorf("http listen: %w", err)
			}
		}
		// No WriteTimeout: artifact uploads and CSV exports can
		// legitimately take minutes. ReadHeaderTimeout stops slow-loris.
		srv = &http.Server{Handler: a.handler, ReadHeaderTimeout: 10 * time.Second,
			ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelWarn)}
		srv.TLSConfig = webTLSConfig(a.webCert)
		a.log.Info("https listening", "addr", ln.Addr().String(), "self_signed", a.cfg.TLSCertFile == "")
		go func() {
			// The certificate comes from TLSConfig, so no file names here.
			err := srv.ServeTLS(ln, "", "")
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("http: %w", err)
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		a.log.Error("shutting down after failure", "err", runErr)
	}

	// Graceful shutdown, roughly the reverse of start-up. HTTP stays up
	// until last so health checks and job status keep answering while
	// work drains.
	a.log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), a.opts.ShutdownTimeout)
	defer cancel()
	stopBG() // schedulers stop picking up new work; the orchestrator lets deployments pause
	if a.roles.Worker {
		if err := a.Runner.Stop(sctx); err != nil {
			a.log.Warn("job workers did not stop in time", "err", err)
		}
	}
	waitOrTimeout(sctx, &bg)
	waitDone(sctx, a.snapshots.Wait) // snapshot/revert operations started over HTTP
	waitDone(sctx, a.muImport.Close) // catalog downloads: cancelled, and recorded as failed
	stopGW()
	if gwDone != nil {
		select {
		case <-gwDone:
		case <-sctx.Done():
		}
	}
	if srv != nil {
		if err := srv.Shutdown(sctx); err != nil {
			a.log.Warn("http shutdown", "err", err)
		}
	}
	a.log.Info("stopped")
	return runErr
}

// dynamicGroups recomputes dynamic group members every minute, which picks
// up changes that arrive outside server edits (scans changing the OS).
func (a *App) dynamicGroups(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := a.Store.RefreshDynamicGroups(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("refresh dynamic groups", "err", err)
		}
	}
}

// sessionCleanup deletes expired login sessions once an hour.
func (a *App) sessionCleanup(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := a.Store.DeleteExpiredSessions(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("delete expired sessions", "err", err)
		}
		if err := a.Store.DeleteExpiredLogins(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("delete expired command-line logins", "err", err)
		}
		if a.purgeBundles != nil {
			a.purgeBundles(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func waitOrTimeout(ctx context.Context, wg *sync.WaitGroup) { waitDone(ctx, wg.Wait) }

// waitDone runs wait and returns when it does or when ctx ends, whichever
// is first (a stuck goroutine must not block shutdown forever).
func waitDone(ctx context.Context, wait func()) {
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// loopbackOrResolvesLocal is the start-up check behind the "agents cannot
// reach this address" warning. Beyond the literal check the API uses
// (gateway.IsLoopbackAddr), it also resolves names, with a short timeout:
// "patchwright.lan" mapped to 127.0.1.1 in /etc/hosts is worth a warning,
// though not a refusal (agents may resolve it differently).
func loopbackOrResolvesLocal(addr string) bool {
	if _, isSRV := agentproto.SRVDomain(addr); isSRV {
		return false // see srvWarnings
	}
	if gateway.IsLoopbackAddr(addr) {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IP.IsLoopback() {
			return false
		}
	}
	return true
}

// srvWarnings looks up the SRV records of each "srv:<domain>" gateway
// address once at start-up and explains the ones that would leave agents
// without a gateway. Only a warning: the agents resolve the records with
// their own DNS servers, which may well see a zone this machine does not
// (split-horizon DNS).
func srvWarnings(addrs []string) []string {
	var out []string
	for _, addr := range addrs {
		domain, ok := agentproto.SRVDomain(addr)
		if !ok {
			continue
		}
		name := "_" + agentproto.SRVService + "._" + agentproto.SRVProto + "." + domain
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, recs, err := net.DefaultResolver.LookupSRV(ctx, agentproto.SRVService, agentproto.SRVProto, domain)
		cancel()
		if err != nil || len(recs) == 0 {
			out = append(out, fmt.Sprintf("gateway address %s: this server cannot look up the SRV records %s (%v). Agents that cannot either fall back to the other addresses; see docs/agent.md \"DNS discovery\"", addr, name, err))
			continue
		}
		for _, r := range recs {
			if gateway.IsLoopbackAddr(strings.TrimSuffix(r.Target, ".")) {
				out = append(out, fmt.Sprintf("gateway address %s: the SRV record %s points at %s, a loopback name: agents on other machines cannot reach it", addr, name, r.Target))
			}
		}
	}
	return out
}

// scanCabDir is where the offline Windows scan package is cached: inside the
// artifact directory (so it is on the same volume and backed up with it), or
// empty when no artifact directory is set.
func scanCabDir(artifactDir string) string {
	if artifactDir == "" {
		return ""
	}
	return filepath.Join(artifactDir, "scan-packages")
}
