// Command patchwright-agent is the optional agent: a single static binary
// that dials out to the Patchwright gateway and acts as a remote transport.
// It carries no patching logic (docs/architecture.md §6).
//
// Usage:
//
//	patchwright-agent install --server host:8443|srv:domain [--server fallback:8443 ...] --token TOKEN --ca-fingerprint SHA256:...
//	    [--proxy http://[user:pass@]host:port|env]
//	    [--run-as service|root|system] [--sudo-mode full|restricted] [--gmsa DOMAIN\name$]
//	    (--token-file FILE|- reads the token from a file or standard input)
//	patchwright-agent run [--config-dir DIR]
//	patchwright-agent uninstall [--purge] [--keep-account]
//	patchwright-agent cleanup [--purge] [--keep-account]
//	patchwright-agent version
//
// install enrolls with the gateway, stores the identity in the config
// directory (/etc/patchwright-agent or C:\ProgramData\Patchwright\agent),
// copies the binary to its permanent location, creates a dedicated service
// account (Linux "patchwright", Windows "patchwright-svc") with the rights
// it needs to elevate, and registers a systemd unit or Windows service that
// runs `patchwright-agent run` as that account. See docs/agent.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/wilminator/patchwright/internal/agent"
	"github.com/wilminator/patchwright/internal/agent/deploy"
	"github.com/wilminator/patchwright/internal/agent/install"
	"github.com/wilminator/patchwright/internal/agent/updatesign"
	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "patchwright-agent:", err)
		// A distinct exit code for "this identity is finished", so the
		// service manager (systemd RestartPreventExitStatus) stops
		// restarting us and monitoring can tell it apart from a crash.
		if errors.Is(err, agent.ErrReenrollRequired) {
			os.Exit(agentproto.ExitReenrollRequired)
		}
		os.Exit(1)
	}
}

// listFlag is a flag that may be repeated (--server a --server b); each
// value may also be a comma-separated list (--server a,b).
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: patchwright-agent <command> [flags]

commands:
  install    enroll with the gateway and install the service
  run        run the agent in the foreground (what the service executes)
  uninstall  stop and remove the service, account and rights (per install.json)
  cleanup    remove leftovers of a broken or record-less install (default names)
  version    print the version
  apply-update  (internal) swap in a staged update and roll back if it fails
`)
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	switch args[0] {
	case "install":
		return cmdInstall(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "uninstall":
		return cmdUninstall("uninstall", args[1:])
	case "cleanup":
		return cmdUninstall("cleanup", args[1:])
	case "apply-update":
		return cmdApplyUpdate(args[1:])
	case "verify-update":
		if len(args) != 3 {
			return errors.New("usage: patchwright-agent verify-update <binary> <bundle.sigstore.json>")
		}
		b, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		if err := updatesign.VerifyFile(args[1], b); err != nil {
			return err
		}
		fmt.Println("signature OK: built and signed by the Patchwright release workflow")
		return nil
	case "version", "-version", "--version":
		fmt.Printf("patchwright-agent %s %s/%s\n", version.Version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	}
	usage()
	return fmt.Errorf("unknown command %q", args[0])
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	var servers listFlag
	fs.Var(&servers, "server", "gateway address, host:port or srv:<domain> for DNS SRV discovery (required); repeat for fallback addresses, primary first")
	proxy := fs.String("proxy", "", `reach the gateway through this HTTP proxy: http://[user:pass@]host:port, or "env" to use HTTPS_PROXY/NO_PROXY`)
	token := fs.String("token", "", "one-time enrollment token (or set "+deploy.TokenEnv+")")
	tokenFile := fs.String("token-file", "", `read the enrollment token from this file, or "-" for standard input (keeps it out of sudo's log)`)
	caFP := fs.String("ca-fingerprint", "", "SHA256 fingerprint of the Patchwright CA (required)")
	dir := fs.String("config-dir", agent.DefaultDir(), "where to store the agent identity")
	noService := fs.Bool("no-service", false, "only enroll; do not install the system service")
	force := fs.Bool("force", false, "re-enroll even if this machine is already enrolled")
	runAs := fs.String("run-as", "", `service identity: "service" (default, dedicated account), "root" (Linux) or "system" (Windows LocalSystem)`)
	sudoMode := fs.String("sudo-mode", "", `Linux: "full" (default; sudo for anything) or "restricted" (package managers and reboot only)`)
	gmsa := fs.String("gmsa", "", `Windows: run as this group managed service account, DOMAIN\name$`)
	unsigned := fs.Bool("allow-unsigned-updates", false, "accept agent updates that are not signed by the Patchwright release workflow (labs and forks only)")
	_ = fs.Parse(args)
	svcOpts := agent.ServiceOptions{
		ConfigDir: *dir, RunAs: *runAs, SudoMode: *sudoMode, GMSA: *gmsa,
		Warnf: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "warning: "+f+"\n", a...) },
	}

	if *token == "" && *tokenFile != "" {
		t, err := readToken(*tokenFile, os.Stdin)
		if err != nil {
			return err
		}
		*token = t
	}
	if *token == "" {
		*token = os.Getenv(deploy.TokenEnv)
	}
	if len(servers) == 0 || *token == "" || *caFP == "" {
		fs.Usage()
		return errors.New("--server, --token and --ca-fingerprint are required")
	}
	if _, err := os.Stat(filepath.Join(*dir, agent.ConfigFile)); err == nil && !*force {
		return fmt.Errorf("already enrolled (%s exists); use --force to re-enroll", filepath.Join(*dir, agent.ConfigFile))
	}
	// A removal by the server that has not run yet would undo this install.
	agent.CancelPendingUninstall(svcOpts.Warnf)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg, err := agent.Enroll(ctx, agent.EnrollOptions{Servers: servers, Token: *token, CAFingerprint: *caFP, Dir: *dir, Proxy: *proxy})
	if err != nil {
		return err
	}
	fmt.Printf("enrolled as %s\n", cfg.AgentID)
	if *unsigned {
		if err := os.WriteFile(filepath.Join(*dir, agent.AllowUnsignedFile), []byte("this agent accepts unsigned updates\n"), 0o644); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "warning: this agent will accept updates that are not signed by the Patchwright release workflow")
	}
	if *noService {
		return nil
	}
	if err := agent.InstallService(svcOpts); err != nil {
		return fmt.Errorf("install service: %w", err)
	}
	how := "dedicated service account"
	if rec, _ := install.LoadRecord(*dir); rec != nil {
		how = rec.Account
	}
	fmt.Printf("service installed and started (%s, running as %s)\n", agent.InstalledBinary, how)
	return nil
}

// readToken returns the enrollment token in the file at path, or on stdin
// when path is "-".
func readToken(path string, stdin io.Reader) (string, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(stdin, 4096))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return "", fmt.Errorf("read the enrollment token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// cmdUninstall implements both "uninstall" (driven by install.json) and
// "cleanup" (default names, no record needed). Both are idempotent: run
// them twice and the second run just finds nothing to do.
//
// --delay and --self-delete are used when the agent schedules its own
// removal for the server (agent.ScheduleSelfUninstall): the delay lets the
// agent's reply reach the server before the service stops, and
// --self-delete removes the temporary uninstaller copy on Windows.
func cmdUninstall(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	dir := fs.String("config-dir", agent.DefaultDir(), "agent identity directory")
	purge := fs.Bool("purge", false, "also delete the agent identity, config and logs")
	keep := fs.Bool("keep-account", false, "keep the service account (its sudo rules / logon rights are still removed)")
	delay := fs.Duration("delay", 0, "wait this long before starting (used by server-initiated removal)")
	selfDelete := fs.Bool("self-delete", false, "delete this executable afterwards (Windows uninstaller copy)")
	_ = fs.Parse(args)
	if *delay > 0 {
		time.Sleep(*delay)
	}
	if *selfDelete {
		defer agent.ScheduleOwnDeletion()
	}
	o := agent.UninstallOptions{
		ConfigDir: *dir, Purge: *purge, KeepAccount: *keep,
		Warnf: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "warning: "+f+"\n", a...) },
	}
	var err error
	if name == "cleanup" {
		err = agent.CleanupService(o)
	} else {
		err = agent.UninstallService(o)
	}
	if err != nil {
		return err
	}
	fmt.Println(name + " complete")
	return nil
}

// cmdApplyUpdate is what the detached updater runs (agent.ScheduleUpdate).
// It is started by the agent, not by people; its log goes to stderr, which
// the transient systemd unit sends to the journal, and to
// <config-dir>/update/apply.log.
func cmdApplyUpdate(args []string) error {
	fs := flag.NewFlagSet("apply-update", flag.ExitOnError)
	dir := fs.String("config-dir", agent.DefaultDir(), "agent identity directory")
	delay := fs.Duration("delay", 0, "wait this long first, so the agent's reply reaches the server")
	confirm := fs.Duration("confirm-timeout", agent.DefaultUpdateConfirmTimeout, "roll back if the new agent has not reconnected within this time")
	selfDelete := fs.Bool("self-delete", false, "delete this executable afterwards (Windows updater copy)")
	_ = fs.Parse(args)
	if *delay > 0 {
		time.Sleep(*delay)
	}
	if *selfDelete {
		defer agent.ScheduleOwnDeletion()
	}
	var logw io.Writer = os.Stderr
	if f, err := os.OpenFile(filepath.Join(*dir, "update", "apply.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		logw = io.MultiWriter(os.Stderr, f)
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(logw, time.Now().Format(time.RFC3339)+" apply-update: "+format+"\n", a...)
	}
	return agent.RunApplyUpdate(*dir, *confirm, logf)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dir := fs.String("config-dir", agent.DefaultDir(), "agent identity directory")
	debug := fs.Bool("debug", false, "verbose logging")
	_ = fs.Parse(args)

	var logOut io.Writer = os.Stderr // journald captures stderr on Linux
	runFn := func(ctx context.Context) error {
		cfg, err := agent.LoadConfig(*dir)
		if err != nil {
			return err
		}
		level := slog.LevelInfo
		if *debug {
			level = slog.LevelDebug
		}
		log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: level}))
		elev, err := elevationFor(*dir)
		if err != nil {
			return err
		}
		log.Info("starting", "version", version.Version, "agent", cfg.AgentID, "servers", cfg.Servers, "proxy", proxyLabel(cfg.Proxy), "elevation", elev.Mode)
		onUninstall := func(req agent.UninstallRequest) error {
			return agent.ScheduleSelfUninstall(*dir, elev, req)
		}
		onUpdate := func(req agent.UpdateRequest, r io.Reader) error {
			return agent.SelfUpdate(*dir, elev, req, r)
		}
		return (&agent.Agent{Config: cfg, Log: log, Elevation: elev, OnUninstall: onUninstall, OnUpdate: onUpdate}).Run(ctx)
	}

	if runtime.GOOS == "windows" {
		// A Windows service has no console, so stderr goes nowhere; log to a
		// file in the config directory instead.
		if f, err := os.OpenFile(filepath.Join(*dir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			defer f.Close()
			logOut = f
		}
	}
	// A service only reports an exit code, so write why it stopped to the log.
	service := func(ctx context.Context) error {
		err := runFn(ctx)
		if err != nil {
			slog.New(slog.NewTextHandler(logOut, nil)).Error("agent stopped", "err", err)
		}
		return err
	}
	if handled, err := agent.RunService(service); handled || err != nil {
		return err
	}
	logOut = os.Stderr
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runFn(ctx)
}

// proxyLabel describes the proxy setting for the log without its password.
func proxyLabel(p string) string {
	switch p {
	case "":
		return "none"
	case agent.ProxyFromEnv:
		return "from environment"
	}
	if u, err := agent.ParseProxy(p); err == nil && u != nil {
		return u.Redacted()
	}
	return "invalid"
}

// elevationFor maps the install record to how `run` honours Sudo requests.
// With no record (enrolled with --no-service, or installed by an older
// version) the agent decides at run time: sudo if not root, else nothing.
func elevationFor(dir string) (agent.Elevation, error) {
	rec, err := install.LoadRecord(dir)
	if err != nil || rec == nil || rec.OS != "linux" {
		return agent.Elevation{}, err
	}
	switch {
	case rec.RunAs == install.RunAsRoot:
		return agent.Elevation{Mode: agent.ElevateNone}, nil
	case rec.SudoMode == install.SudoRestricted:
		return agent.Elevation{Mode: agent.ElevateShims, ShimDir: rec.ShimDir}, nil
	}
	return agent.Elevation{Mode: agent.ElevateSudo}, nil
}
