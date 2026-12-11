// Command patchwright is the Patchwright control plane. One binary runs in
// any combination of three roles (see docs/architecture.md §2):
//
//	server  - REST API, web UI, authentication
//	worker  - runs jobs, deployments, schedules and other background work
//	gateway - accepts outbound agent connections (mTLS)
//
// Subcommands:
//
//	patchwright [serve] [--roles server,worker,gateway]   run (the default)
//	patchwright migrate                                    update the database schema and exit
//	patchwright gen-key                                    print a new random 32-byte key (base64)
//	patchwright rewrap-secrets                             re-wrap stored data keys with the current master key
//	patchwright reset-admin-password [--username admin]    set a new password and print it
//	patchwright version                                    print the version
//	patchwright healthcheck                                exit 0 if /healthz answers (Docker HEALTHCHECK)
//
// Configuration comes from an optional YAML file plus environment variables;
// see internal/config and docs/deployments.md.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/server"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
	"github.com/wilminator/patchwright/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "patchwright:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "serve"
	// No subcommand, or flags first ("patchwright -roles worker"), means
	// serve; the second form keeps older command lines working.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve(args)
	case "migrate":
		return migrate(args)
	case "gen-key":
		k, err := vault.GenerateMasterKey()
		if err != nil {
			return err
		}
		fmt.Println(k)
		return nil
	case "rewrap-secrets":
		return rewrapSecrets(args)
	case "reset-admin-password":
		return resetAdminPassword(args)
	case "version", "--version", "-version":
		fmt.Println(version.Version)
		return nil
	case "healthcheck":
		return healthcheck()
	case "help", "-h", "--help":
		fmt.Println("usage: patchwright [serve [--roles server,worker,gateway] | migrate | gen-key | rewrap-secrets | reset-admin-password [--username admin] | version | healthcheck]")
		return nil
	default:
		return fmt.Errorf("unknown command %q (try `patchwright help`)", cmd)
	}
}

// loadConfig loads the configuration and builds the JSON logger, then logs
// any warnings the loader collected (it ran before a logger existed).
// serve logs to stdout (container convention); the one-shot commands log
// to stderr so their stdout carries only the result, e.g. a password
// captured with $(patchwright reset-admin-password).
func loadConfig(logTo io.Writer) (*config.Config, *slog.Logger, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	log := slog.New(slog.NewJSONHandler(logTo, &slog.HandlerOptions{Level: cfg.SlogLevel()}))
	slog.SetDefault(log)
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	return cfg, log, nil
}

// signalContext is cancelled on Ctrl+C or `docker stop` (SIGTERM).
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func serve(args []string) error {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	rolesFlag := fl.String("roles", "server,worker,gateway", "comma-separated roles to run")
	if err := fl.Parse(args); err != nil {
		return err
	}
	roles, err := server.ParseRoles(*rolesFlag)
	if err != nil {
		return err
	}
	cfg, log, err := loadConfig(os.Stdout)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	app, err := server.New(ctx, cfg, server.Options{Roles: roles, Logger: log})
	if err != nil {
		return err
	}
	defer app.Close()
	return app.Run(ctx)
}

// openStore connects using the configured database URL.
func openStore(ctx context.Context, cfg *config.Config) (*store.PG, error) {
	dsn, err := cfg.DSN()
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, dsn)
}

func migrate(_ []string) error {
	cfg, log, err := loadConfig(os.Stderr)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := server.Migrate(ctx, st); err != nil {
		return err
	}
	log.Info("database schema is up to date")
	return nil
}

// rewrapSecrets is step 2 of a master key rotation (see
// internal/vault/keyring.go): run it with the new key as
// PATCHWRIGHT_MASTER_KEY and the old one as PATCHWRIGHT_MASTER_KEY_PREVIOUS,
// or with PATCHWRIGHT_KMS set to move every secret onto the KMS key (and
// onto its newest key version after a rotation inside the KMS).
func rewrapSecrets(_ []string) error {
	cfg, _, err := loadConfig(os.Stderr)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	ring, err := cfg.KeyRing(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("wrapping with %s\n", ring.CurrentKeyID())
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	// Make sure every table exists so the queries below cannot fail on a
	// database an older version created.
	if err := server.Migrate(ctx, st); err != nil {
		return err
	}
	counts, err := server.RewrapSecrets(ctx, st.Pool(), ring)
	for _, c := range counts {
		fmt.Printf("%-20s rewrapped %d, already current %d\n", c.Table, c.Rewrapped, c.Unchanged)
	}
	if err != nil {
		return err
	}
	fmt.Printf("all secrets are wrapped with key %s; the previous key can now be removed\n", ring.CurrentKeyID())
	return nil
}

// resetAdminPassword sets a new password for a local user: the way back in
// when the bootstrap password was lost. It needs database access, which
// already implies full control, so no other authentication is asked for.
func resetAdminPassword(args []string) error {
	fl := flag.NewFlagSet("reset-admin-password", flag.ContinueOnError)
	username := fl.String("username", "admin", "local user whose password to reset")
	if err := fl.Parse(args); err != nil {
		return err
	}
	cfg, _, err := loadConfig(os.Stderr)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	u, _, err := st.GetUserByUsername(ctx, *username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no user %q", *username)
		}
		return err
	}
	if u.Source != "" && u.Source != "local" {
		return fmt.Errorf("user %q signs in through %s; it has no local password", u.Username, u.Source)
	}
	pw := strings.TrimRight(os.Getenv("PATCHWRIGHT_NEW_PASSWORD"), "\r\n")
	generated := pw == ""
	if generated {
		if pw, err = vault.GenerateMasterKey(); err != nil { // 32 random bytes, base64: a strong password
			return err
		}
		pw = strings.TrimRight(pw, "=")
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, u.ID, hash); err != nil {
		return err
	}
	_ = st.Audit(ctx, model.AuditEntry{Actor: "system", Action: "user.password_reset", Target: fmt.Sprintf("user:%d", u.ID)})
	if u.Disabled {
		fmt.Fprintf(os.Stderr, "warning: user %q is disabled; enable it in the UI or the password will not work\n", u.Username)
	}
	if generated {
		fmt.Println(pw)
	} else {
		fmt.Fprintf(os.Stderr, "password for %q set from PATCHWRIGHT_NEW_PASSWORD\n", u.Username)
	}
	return nil
}

// healthcheck asks the local server for /healthz. The runtime image is
// distroless (no shell, no curl), so Docker's HEALTHCHECK runs this
// subcommand instead. It deliberately avoids anything that could fail for
// reasons other than "the server is down": a config error falls back to
// the default port.
func healthcheck() error {
	listen := ":8080"
	scheme := "http"
	if cfg, err := config.Load(); err == nil {
		listen = cfg.Listen
		if cfg.TLSCertFile != "" {
			scheme = "https"
		}
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		port = "8080"
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		// We are checking our own process on loopback; the certificate is
		// for the public name, so it cannot verify against 127.0.0.1.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
	}
	resp, err := client.Get(scheme + "://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}
