package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/vault"
)

// TestServeEndToEnd proves the wiring: it builds the whole application
// against a real Postgres, serves it on a random port, and drives it over
// HTTP the way the web UI does. It runs in a private schema so it cannot
// collide with the tables other packages' tests create in the same
// database.
func TestServeEndToEnd(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	schema := fmt.Sprintf("pw_server_it_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}

	oldKey := bytes.Repeat([]byte{1}, vault.MasterKeySize)
	cfg := &config.Config{
		DatabaseURL:      url + sep + "search_path=" + schema,
		MasterKey:        oldKey,
		AdminPassword:    "integration-test-password",
		ArtifactDir:      t.TempDir(),
		AgentDownloadDir: t.TempDir(),
		Workers:          2,
		PublicURL:        "https://patchwright.test",
		TLSDir:           t.TempDir(),
		LogLevel:         "info",
	}
	cfg.Gateway.PublicAddr = "patchwright.test:8443"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gwln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	webFS := fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>Patchwright</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	app, err := New(ctx, cfg, Options{
		Roles:    Roles{Server: true, Worker: true, Gateway: true},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Listener: ln, GatewayListener: gwln, WebFS: webFS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if app.BootstrapPassword != "" {
		t.Fatal("a configured admin password must not be replaced by a generated one")
	}
	runCtx, stop := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() { runErr <- app.Run(runCtx) }()
	defer func() {
		stop()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run did not return after shutdown")
		}
	}()

	base := "https://" + ln.Addr().String()
	// The test server presents a generated self-signed certificate.
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
	defer tr.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: tr}
	call := func(method, path string, body any, want int) []byte {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, base+path, rd)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "patchwright") // CSRF header the UI sends
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, out)
		}
		return out
	}

	// Wait for the listener goroutine.
	for i := 0; ; i++ {
		resp, err := c.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			break
		}
		if i > 50 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	call("GET", "/api/v1/servers", nil, http.StatusUnauthorized)
	call("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": cfg.AdminPassword}, http.StatusOK)

	var cred struct{ ID int64 }
	json.Unmarshal(call("POST", "/api/v1/credentials", map[string]any{
		"name": "lab-ssh", "account_type": "linux_local", "username": "root", "secret": map[string]string{"password": "hunter2"},
	}, http.StatusCreated), &cred)
	if cred.ID == 0 {
		t.Fatal("credential id missing")
	}
	call("POST", "/api/v1/servers", map[string]any{
		"name": "web1", "address": "192.0.2.10", "transports": []string{"ssh"}, "credential_id": cred.ID,
	}, http.StatusCreated)
	if out := call("GET", "/api/v1/servers", nil, http.StatusOK); !bytes.Contains(out, []byte(`"web1"`)) {
		t.Fatalf("server list: %s", out)
	}

	// One endpoint from every package proves each Routes was mounted.
	for _, p := range []string{
		"/api/v1/reports/compliance", "/api/v1/apps", "/api/v1/artifacts", "/api/v1/deployment-plans",
		"/api/v1/snapshot-providers", "/api/v1/import-sources", "/api/v1/agents", "/api/v1/auth/me",
	} {
		call("GET", p, nil, http.StatusOK)
	}
	if out := call("GET", "/api/v1/apps", nil, http.StatusOK); len(out) < 50 {
		t.Fatalf("built-in app catalog not seeded: %s", out)
	}
	call("GET", "/api/v1/does-not-exist", nil, http.StatusNotFound)

	// The SPA: files, client-side routes fall back to index.html, hashed
	// assets are cached for long.
	if out := call("GET", "/", nil, http.StatusOK); !bytes.Contains(out, []byte("<title>Patchwright")) {
		t.Fatalf("index: %s", out)
	}
	if out := call("GET", "/servers/1", nil, http.StatusOK); !bytes.Contains(out, []byte("<title>Patchwright")) {
		t.Fatalf("deep link: %s", out)
	}
	resp, err := c.Get(base + "/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset cache header %q", resp.Header.Get("Cache-Control"))
	}
	call("GET", "/assets/missing.js", nil, http.StatusNotFound)

	// Key rotation: re-wrap everything sealed so far (the credential and
	// the gateway CA key) under a new master key, then prove a ring with
	// only the new key opens the credential.
	newKey := bytes.Repeat([]byte{2}, vault.MasterKeySize)
	ring, err := vault.NewKeyRing(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := RewrapSecrets(ctx, app.Store.Pool(), ring)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, c := range counts {
		got[c.Table] = c.Rewrapped
	}
	if got["credentials"] != 1 || got["gateway_ca"] != 1 {
		t.Fatalf("rewrap counts %+v", counts)
	}
	counts, _ = RewrapSecrets(ctx, app.Store.Pool(), ring)
	for _, c := range counts {
		if c.Rewrapped != 0 {
			t.Fatalf("second rewrap changed %+v", c)
		}
	}
	only, _ := vault.NewKeyRing(newKey)
	ct, wk, err := app.Store.GetCredentialSecret(ctx, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := vault.OpenSecret(ctx, vault.New(only), ct, wk)
	if err != nil || sec.Password != "hunter2" {
		t.Fatalf("open after rotation: %v", err)
	}
}

func TestParseRoles(t *testing.T) {
	r, err := ParseRoles("worker, gateway")
	if err != nil || r.Server || !r.Worker || !r.Gateway || r.String() != "worker,gateway" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := ParseRoles("web"); err == nil {
		t.Fatal("want error")
	}
}
