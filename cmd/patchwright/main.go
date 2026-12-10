// Command patchwright is the Patchwright control plane. One binary runs in
// any combination of three roles (see docs/architecture.md §2):
//
//	server  - REST API, web UI, authentication
//	worker  - claims jobs from Postgres and runs them against servers
//	gateway - accepts outbound agent connections (mTLS)
//
// In a lab, run all roles in one process: patchwright -roles server,worker,gateway
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wilminator/patchwright/internal/version"
)

func main() {
	listen := flag.String("listen", ":8080", "HTTP listen address for the server role")
	roles := flag.String("roles", "server,worker,gateway", "comma-separated roles to run")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	enabled := map[string]bool{}
	for _, r := range strings.Split(*roles, ",") {
		enabled[strings.TrimSpace(r)] = true
	}
	log.Info("starting patchwright", "version", version.Version, "roles", *roles)

	// Stop cleanly on Ctrl+C or `docker stop` (SIGTERM).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !enabled["server"] {
		// Worker and gateway roles arrive in Phase 1 / the agent phase.
		<-ctx.Done()
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, version.Version)
	})

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Info("http listening", "addr", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("http server failed", "err", err)
		os.Exit(1)
	}
}
