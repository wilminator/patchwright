package callback

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func params() scriptParams {
	return scriptParams{URL: "https://pw.example.com/api/v1/callbacks/reboot/TOK", ID: "abc123", Pin: Pin{SPKI: "sha256//AAAA=", CertSHA256: "BEEF"}}
}

// The Linux scripts must be valid shell, and nothing may be left unfilled.
func TestLinuxScriptsParse(t *testing.T) {
	for name, s := range map[string]string{"install": linuxInstall(params()), "check": linuxCheck(params()), "remove": linuxRemove(params())} {
		if strings.Contains(s, "@URL@") || strings.Contains(s, "@ID@") || strings.Contains(s, "@PIN@") {
			t.Errorf("%s: placeholder left", name)
		}
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	body := strings.NewReplacer("@URL@", shq("u"), "@PIN@", shq(""), "@ID@", "x").Replace(linuxBody)
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("body: %v\n%s", err, out)
	}
	if !strings.Contains(linuxInstall(params()), "--pinnedpubkey") && !strings.Contains(linuxInstall(params()), "sha256//AAAA=") {
		t.Error("pin missing")
	}
}

// The unit must not be oneshot: a oneshot unit holds up the end of the boot,
// and the script waits for the boot to end before it reports.
func TestLinuxUnitDoesNotHoldUpBoot(t *testing.T) {
	in := linuxInstall(params())
	if !strings.Contains(in, "Type=simple") || strings.Contains(in, "Type=oneshot") {
		t.Fatal("callback unit must be Type=simple")
	}
	// Ubuntu's unattended-upgrade-shutdown is always running and its process
	// name is unattended-upgr: matching that name would wait the full hour.
	if strings.Contains(linuxBody, "unattended-upgr'") {
		t.Fatal("idle check matches unattended-upgrade-shutdown")
	}
}

// Windows scripts are plain ASCII (they go through WinRM and a .ps1 file on
// a 2012 R2 host) and carry the URL and pin.
func TestWindowsScripts(t *testing.T) {
	for name, s := range map[string]string{"install": windowsInstall(params()), "check": windowsCheck(params()), "remove": windowsRemove(params())} {
		for _, r := range s {
			if r > 127 {
				t.Fatalf("%s: non-ASCII %q", name, r)
			}
		}
		if strings.Contains(s, "@URL@") || strings.Contains(s, "@ID@") || strings.Contains(s, "@PIN@") {
			t.Errorf("%s: placeholder left", name)
		}
	}
	in := windowsInstall(params())
	if !strings.Contains(in, "callbacks/reboot/TOK") || !strings.Contains(in, "BEEF") || !strings.Contains(in, "/SC ONSTART") {
		t.Fatal("install script incomplete")
	}
	// Invoke-RestMethod has no -UseBasicParsing before PowerShell 5, so on
	// Server 2012 R2 (PowerShell 4) every report would fail.
	if strings.Contains(windowsBody, "Invoke-RestMethod") || !strings.Contains(windowsBody, "Invoke-WebRequest") {
		t.Fatal("report must use Invoke-WebRequest")
	}
}

func testService(t *testing.T) *Service {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	// Work in a schema of our own so nothing here touches other packages'
	// tables in a shared test database.
	boot, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(boot.Close)
	for _, q := range []string{`DROP SCHEMA IF EXISTS callback_test CASCADE`, `CREATE SCHEMA callback_test`} {
		if _, err := boot.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	pcfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	pcfg.ConnConfig.RuntimeParams["search_path"] = "callback_test"
	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	for _, q := range []string{
		`CREATE TABLE servers (id bigint PRIMARY KEY)`,
		`CREATE TABLE app_settings (key text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`,
		`INSERT INTO servers VALUES (1), (2)`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := fs.ReadFile(Migrations, "migrations/00800_reboot_callbacks.sql")
	up, _, _ := strings.Cut(string(b), "-- +goose Down")
	if _, err := pool.Exec(ctx, strings.ReplaceAll(up, "-- +goose Up", "")); err != nil {
		t.Fatal(err)
	}
	return &Service{DB: pool, PublicURL: "https://pw.example.com"}
}

func TestOptInAndOverride(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	if s.IsEnabled(ctx, 1) {
		t.Fatal("must be off by default")
	}
	if _, err := s.Prepare(ctx, 1, 10, "linux"); err == nil {
		t.Fatal("prepare must refuse while off")
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO app_settings (key,value) VALUES ('reboot_callback','{"enabled":true}')`); err != nil {
		t.Fatal(err)
	}
	if !s.IsEnabled(ctx, 1) || !s.IsEnabled(ctx, 2) {
		t.Fatal("global on")
	}
	if err := s.SetServerMode(ctx, 2, ModeOff); err != nil {
		t.Fatal(err)
	}
	if !s.IsEnabled(ctx, 1) || s.IsEnabled(ctx, 2) {
		t.Fatal("server 2 opted out")
	}
	if err := s.SetServerMode(ctx, 2, ModeDefault); err != nil || !s.IsEnabled(ctx, 2) {
		t.Fatal("default restores global")
	}
	s.PublicURL = "http://plain"
	if s.IsEnabled(ctx, 1) {
		t.Fatal("http URL must disable the callback")
	}
}

func TestReportOnceExpireAndPoll(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	_ = s.SetServerMode(ctx, 1, ModeOn)
	h, err := s.Prepare(ctx, 1, 10, "windows")
	if err != nil {
		t.Fatal(err)
	}
	tok := between(h.Install, "callbacks/reboot/", "'")
	if tok == "" {
		t.Fatalf("no token in script")
	}
	mux := http.NewServeMux()
	s.Routes(mux)
	post := func(token, body string) int {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", ReportPath+token, strings.NewReader(body)))
		return w.Code
	}
	if _, ok, _ := s.Poll(ctx, h); ok {
		t.Fatal("nothing reported yet")
	}
	if c := post("wrong", `{"boot_time":"2026-12-12T10:00:00Z"}`); c != http.StatusForbidden {
		t.Fatalf("wrong token: %d", c)
	}
	if c := post(tok, `{"boot_time":"2999-01-01T00:00:00Z"}`); c != http.StatusBadRequest {
		t.Fatalf("future boot: %d", c)
	}
	if c := post(tok, `{"boot_time":"2026-12-12T10:00:00Z","reboot_needed":true}`); c != http.StatusNoContent {
		t.Fatalf("report: %d", c)
	}
	if c := post(tok, `{"boot_time":"2026-12-12T11:00:00Z"}`); c != http.StatusForbidden {
		t.Fatalf("second use: %d", c)
	}
	r, ok, err := s.Poll(ctx, h)
	if err != nil || !ok || r.RebootNeeded == nil || !*r.RebootNeeded || r.BootTime.Hour() != 10 {
		t.Fatalf("poll: %+v %v %v", r, ok, err)
	}
	// Expired tokens are refused.
	s.TTL = time.Second
	h2, _ := s.Prepare(ctx, 1, 11, "linux")
	tok2 := between(h2.Install, "callbacks/reboot/", "'")
	s.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if err := s.Accept(ctx, tok2, reportBody{BootTime: time.Now()}); err != ErrRefused {
		t.Fatalf("expired: %v", err)
	}
	s.Forget(ctx, h)
	if _, ok, _ := s.Poll(ctx, h); ok {
		t.Fatal("forgotten")
	}
}

func between(s, a, b string) string {
	_, rest, ok := strings.Cut(s, a)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, b)
	return v
}
