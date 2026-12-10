package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

// testStore connects to PATCHWRIGHT_TEST_DATABASE_URL and recreates the
// catalog tables by running each migration's Down then Up section. We do
// that by hand rather than with goose to keep goose out of test deps.
func testStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	files, _ := fs.Glob(Migrations, "migrations/*.sql")
	for i := len(files) - 1; i >= 0; i-- {
		b, _ := fs.ReadFile(Migrations, files[i])
		_, down, _ := strings.Cut(string(b), "-- +goose Down")
		for _, stmt := range strings.Split(down, ";") {
			_, _ = pool.Exec(ctx, strings.Replace(stmt, "DROP TABLE", "DROP TABLE IF EXISTS", 1))
		}
	}
	for _, f := range files {
		b, _ := fs.ReadFile(Migrations, f)
		up, _, _ := strings.Cut(string(b), "-- +goose Down")
		if _, err := pool.Exec(ctx, up); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	return NewStore(pool)
}

func TestStoreCRUDAndSeed(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	apps, _ := s.ListApps(ctx, AppFilter{})
	n := len(apps)
	// Disable one built-in; reseeding must keep that choice.
	var chrome model.AppDefinition
	for _, a := range apps {
		if a.Key == "google-chrome" {
			chrome = a
		}
	}
	chrome.Enabled = false
	if _, err := s.UpdateApp(ctx, chrome); err != nil {
		t.Fatal(err)
	}
	if err := s.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetApp(ctx, chrome.ID)
	if got.Enabled {
		t.Error("reseed re-enabled a disabled built-in")
	}
	apps, _ = s.ListApps(ctx, AppFilter{})
	if len(apps) != n {
		t.Errorf("reseed changed count %d -> %d", n, len(apps))
	}
	custom := model.AppDefinition{Key: "acme", Name: "Acme", Enabled: true, OSFamily: "linux",
		DetectKind: DetectPackage, DetectTarget: "acme", LatestKind: LatestManual, LatestManual: "2.0"}
	c, err := s.CreateApp(ctx, custom)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateApp(ctx, custom); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate key: want ErrConflict, got %v", err)
	}
	if err := s.DeleteApp(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetApp(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestLatestServiceCaches(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	var hits atomic.Int32
	fail := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail.Load() {
			w.WriteHeader(500)
			return
		}
		w.Write([]byte(`{"tag_name":"v1.2.3"}`))
	}))
	defer srv.Close()
	app, err := s.CreateApp(ctx, model.AppDefinition{Key: "x", Name: "X", Enabled: true, OSFamily: "linux",
		DetectKind: DetectCommand, DetectTarget: "x", LatestKind: LatestGitHub, LatestSource: "o/r"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ls := &LatestService{Store: s, Fetcher: &Fetcher{Client: srv.Client(), GitHubAPI: srv.URL},
		TTL: time.Hour, Now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		info, err := ls.Latest(ctx, app, false)
		if err != nil || info.Version != "1.2.3" {
			t.Fatalf("got %+v, %v", info, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("want 1 fetch, got %d", hits.Load())
	}
	// After the TTL a failing source keeps the last good version.
	now = now.Add(2 * time.Hour)
	fail.Store(true)
	info, _ := ls.Latest(ctx, app, false)
	if info.Version != "1.2.3" || info.Error == "" {
		t.Fatalf("stale fallback: %+v", info)
	}
}

func TestRunAppCheck(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	mk := func(a model.AppDefinition) model.AppDefinition {
		a.Enabled, a.OSFamily = true, "windows"
		out, err := s.CreateApp(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	mk(model.AppDefinition{Key: "chrome", Name: "Chrome", DetectKind: DetectRegistry, DetectTarget: "^Google Chrome$", LatestKind: LatestManual, LatestManual: "131.0.1"})
	mk(model.AppDefinition{Key: "npp", Name: "Notepad++", DetectKind: DetectRegistry, DetectTarget: `^Notepad\+\+`, LatestKind: LatestManual, LatestManual: "8.6.4"})
	mk(model.AppDefinition{Key: "absent", Name: "Absent", DetectKind: DetectRegistry, DetectTarget: "^Nope", LatestKind: LatestManual})
	mk(model.AppDefinition{Key: "tool", Name: "Tool", DetectKind: DetectFile, DetectTarget: `%ProgramFiles%\Tool\tool.exe`, LatestKind: LatestManual, LatestManual: "2.0"})

	ft := fake.New(transport.WinRM)
	ft.On("Uninstall", fake.Response{Stdout: wrap(`[{"name":"Google Chrome","version":"130.0.5"},{"name":"Notepad++ (64-bit x64)","version":"8.6.4"}]`)})
	ft.On("VersionInfo", fake.Response{Stdout: wrap("1.9.0.0")})
	c := &Checker{Store: s, Latest: &LatestService{Store: s, Fetcher: &Fetcher{}}}
	var log bytes.Buffer
	sts, err := c.RunAppCheck(ctx, ft, model.Server{ID: 7, Name: "win1", OSFamily: "windows"}, &log)
	if err != nil {
		t.Fatal(err)
	}
	if len(sts) != 3 {
		t.Fatalf("want 3 statuses, got %+v\n%s", sts, log.String())
	}
	saved, _ := s.ListStatuses(ctx, 7)
	upd := map[string]bool{}
	for _, st := range saved {
		upd[st.AppKey] = st.UpdateAvailable
	}
	if !upd["chrome"] || upd["npp"] || !upd["tool"] || len(saved) != 3 {
		t.Fatalf("unexpected statuses %+v", saved)
	}
	if _, err := c.RunAppCheck(ctx, ft, model.Server{ID: 8}, nil); err == nil {
		t.Error("unknown OS should fail")
	}
}

func TestHTTP(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	if err := s.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	var enq []model.Job
	api := &API{Store: s, Latest: &LatestService{Store: s, Fetcher: &Fetcher{}},
		ServerLookup: func(_ context.Context, id int64) (model.Server, error) {
			if id == 1 {
				return model.Server{ID: 1, OSFamily: "windows", GroupIDs: []int64{10}}, nil
			}
			return model.Server{}, store.ErrNotFound
		},
		Enqueue: func(_ context.Context, j model.Job) (model.Job, error) {
			enq = append(enq, j)
			j.ID = 99
			return j, nil
		},
	}
	mux := http.NewServeMux()
	api.Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	groupOp := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{10: model.RoleOperator}}
	otherOp := auth.Principal{Username: "op2", GroupRoles: map[int64]model.Role{11: model.RoleOperator}}
	do := func(p auth.Principal, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r = r.WithContext(auth.WithPrincipal(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := do(admin, "POST", "/api/v1/apps", `{"key":"acme","name":"Acme","os_family":"windows","detect_kind":"registry_display_name","detect_target":"^Acme","latest_kind":"manual","latest_manual":"1.0"}`)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created model.AppDefinition
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if !created.Enabled {
		t.Error("enabled should default to true")
	}
	if w := do(admin, "POST", "/api/v1/apps", `{"key":"bad","name":"B","os_family":"windows","detect_kind":"registry_display_name","detect_target":"(("}`); w.Code != 400 {
		t.Errorf("invalid regex: %d", w.Code)
	}
	if w := do(groupOp, "POST", "/api/v1/apps", `{}`); w.Code != 403 {
		t.Errorf("non-admin create: %d", w.Code)
	}
	var list struct{ Items []model.AppDefinition }
	_ = json.Unmarshal(do(groupOp, "GET", "/api/v1/apps", "").Body.Bytes(), &list)
	var builtin model.AppDefinition
	for _, a := range list.Items {
		if a.BuiltIn {
			builtin = a
			break
		}
	}
	path := "/api/v1/apps/" + itoa(builtin.ID)
	if w := do(admin, "PATCH", path, `{"detect_target":"x"}`); w.Code != 400 {
		t.Errorf("edit built-in target: %d", w.Code)
	}
	if w := do(admin, "PATCH", path, `{"enabled":false}`); w.Code != 200 {
		t.Errorf("disable built-in: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "DELETE", path, ""); w.Code != 409 {
		t.Errorf("delete built-in: %d", w.Code)
	}
	if w := do(admin, "DELETE", "/api/v1/apps/"+itoa(created.ID), ""); w.Code != 204 {
		t.Errorf("delete custom: %d", w.Code)
	}
	if w := do(groupOp, "POST", "/api/v1/servers/1/app-check", ""); w.Code != 202 || len(enq) != 1 || enq[0].Kind != model.JobAppCheck {
		t.Errorf("app-check: %d %+v", w.Code, enq)
	}
	if w := do(otherOp, "POST", "/api/v1/servers/1/app-check", ""); w.Code != 404 {
		t.Errorf("out-of-scope app-check: %d", w.Code)
	}
	if w := do(groupOp, "GET", "/api/v1/servers/1/apps", ""); w.Code != 200 {
		t.Errorf("server apps: %d", w.Code)
	}
	if w := do(admin, "GET", "/api/v1/servers/2/apps", ""); w.Code != 404 {
		t.Errorf("missing server: %d", w.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
