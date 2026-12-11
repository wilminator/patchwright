package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

type dbFixture struct {
	pg  *store.PG
	st  *Store
	srv model.Server
	mux *http.ServeMux
	enq []model.Job
}

func newDB(t *testing.T) *dbFixture {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pg, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	if err := pg.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	files, _ := fs.Glob(Migrations, "migrations/*.sql")
	for i := len(files) - 1; i >= 0; i-- {
		b, _ := fs.ReadFile(Migrations, files[i])
		_, down, _ := strings.Cut(string(b), "-- +goose Down")
		for _, stmt := range strings.Split(down, ";") {
			_, _ = pg.Pool().Exec(ctx, strings.Replace(stmt, "DROP TABLE", "DROP TABLE IF EXISTS", 1))
		}
	}
	for _, name := range files {
		b, _ := fs.ReadFile(Migrations, name)
		up, _, _ := strings.Cut(string(b), "-- +goose Down")
		if _, err := pg.Pool().Exec(ctx, up); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.Pool().Exec(ctx, `TRUNCATE servers, groups RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	f := &dbFixture{pg: pg, st: NewStore(pg.Pool())}
	g, err := pg.CreateGroup(ctx, model.Group{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	f.srv, err = pg.CreateServer(ctx, model.Server{Name: "web1", Address: "web1", Transports: []string{"ssh"}})
	if err != nil {
		t.Fatal(err)
	}
	g.ServerIDs = []int64{f.srv.ID}
	if _, err := pg.UpdateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := pg.SaveScanResult(ctx, f.srv.ID, store.ScanResult{OSFamily: "linux", OSName: "Ubuntu", OSVersion: "24.04", Driver: "apt"}); err != nil {
		t.Fatal(err)
	}
	f.srv, _ = pg.GetServer(ctx, f.srv.ID)
	f.mux = http.NewServeMux()
	(&API{Store: f.st, ServerLookup: pg.GetServer,
		ListServers: func(ctx context.Context) ([]model.Server, error) { return pg.ListServers(ctx, store.ServerFilter{}) },
		Enqueue: func(_ context.Context, j model.Job) (model.Job, error) {
			j.ID = int64(len(f.enq) + 1)
			f.enq = append(f.enq, j)
			return j, nil
		}}).Routes(f.mux)
	return f
}

func (f *dbFixture) call(p auth.Principal, method, path string, body any) *httptest.ResponseRecorder {
	var rd bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&rd).Encode(body)
	}
	req := httptest.NewRequest(method, path, &rd)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

var (
	adminP    = auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	viewerP   = auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}
	operatorP = auth.Principal{Username: "o", Roles: []model.Role{model.RoleOperator}}
)

func TestSeedBuiltinsKeepsEnabledChoice(t *testing.T) {
	f := newDB(t)
	ctx := context.Background()
	if err := f.st.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	defs, _ := f.st.ListDefinitions(ctx, DefFilter{})
	if len(defs) < 20 {
		t.Fatalf("only %d built-ins", len(defs))
	}
	java := defs[0]
	for _, d := range defs {
		if d.Key == "java" {
			java = d
		}
	}
	if _, err := f.st.SetEnabled(ctx, java.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SeedBuiltins(ctx); err != nil { // restart
		t.Fatal(err)
	}
	again, _ := f.st.GetDefinition(ctx, java.ID)
	if again.Enabled {
		t.Error("re-seeding re-enabled a definition the admin disabled")
	}
	if len(again.VersionMethods) == 0 {
		t.Error("version methods lost")
	}
}

func TestSaveScanKeepsFirstSeenAndHonoursCompleteness(t *testing.T) {
	f := newDB(t)
	ctx := context.Background()
	d, err := f.st.CreateDefinition(ctx, Definition{Key: "x", Name: "X", Enabled: true, OSFamily: "any", Patterns: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	fa := Finding{ServerID: f.srv.ID, DefinitionID: d.ID, Path: "/opt/a/x", Version: "1.0", ManagedBy: "none"}
	fb := Finding{ServerID: f.srv.ID, DefinitionID: d.ID, Path: "/opt/b/x", Version: "1.0", ManagedBy: "none"}
	meta := ScanMeta{ServerID: f.srv.ID, DefinitionIDs: []int64{d.ID}, Complete: true}
	if err := f.st.SaveScan(ctx, meta, []Finding{fa, fb}); err != nil {
		t.Fatal(err)
	}
	first, _ := f.st.ListFindings(ctx, f.srv.ID)
	if len(first) != 2 {
		t.Fatalf("%d findings", len(first))
	}
	// Incomplete scan that only saw /opt/a: /opt/b must stay.
	fa.Version = "1.1"
	meta.Complete = false
	if err := f.st.SaveScan(ctx, meta, []Finding{fa}); err != nil {
		t.Fatal(err)
	}
	mid, _ := f.st.ListFindings(ctx, f.srv.ID)
	if len(mid) != 2 {
		t.Errorf("incomplete scan deleted findings: %d left", len(mid))
	}
	if mid[0].Version != "1.1" || !mid[0].FirstSeen.Equal(first[0].FirstSeen) {
		t.Errorf("update/first_seen: %+v vs %+v", mid[0], first[0])
	}
	// Complete scan that only saw /opt/a removes /opt/b.
	meta.Complete = true
	if err := f.st.SaveScan(ctx, meta, []Finding{fa}); err != nil {
		t.Fatal(err)
	}
	last, _ := f.st.ListFindings(ctx, f.srv.ID)
	if len(last) != 1 || last[0].Path != "/opt/a/x" {
		t.Errorf("after complete scan: %+v", last)
	}
	if m, err := f.st.LastScan(ctx, f.srv.ID); err != nil || !m.Complete {
		t.Errorf("last scan: %+v %v", m, err)
	}
}

func TestScanAPI(t *testing.T) {
	f := newDB(t)
	ctx := context.Background()
	if err := f.st.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	java, _ := f.st.ListDefinitions(ctx, DefFilter{})
	var javaID, winOnly int64
	for _, d := range java {
		if d.Key == "java" {
			javaID = d.ID
		}
		if d.Key == "winscp" {
			winOnly = d.ID
		}
	}
	// A viewer may not start scans.
	if rec := f.call(viewerP, "POST", "/api/v1/discovery/scans", ScanRequest{DefinitionIDs: []int64{javaID}, ServerIDs: []int64{f.srv.ID}}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer: %d", rec.Code)
	}
	// Nothing chosen.
	if rec := f.call(operatorP, "POST", "/api/v1/discovery/scans", ScanRequest{ServerIDs: []int64{f.srv.ID}}); rec.Code != http.StatusBadRequest {
		t.Errorf("no definitions: %d", rec.Code)
	}
	// By group: one job, with resolved options in its params.
	grp, _ := f.pg.ListGroups(ctx)
	rec := f.call(operatorP, "POST", "/api/v1/discovery/scans", ScanRequest{DefinitionIDs: []int64{javaID, javaID}, GroupIDs: []int64{grp[0].ID},
		Options: &Options{RootsLinux: []string{"/opt/"}, MaxDepth: 4}})
	if rec.Code != http.StatusAccepted || len(f.enq) != 1 {
		t.Fatalf("%d %s enq=%d", rec.Code, rec.Body, len(f.enq))
	}
	var p JobParams
	_ = json.Unmarshal(f.enq[0].Params, &p)
	if f.enq[0].Kind != JobKind || len(p.DefinitionIDs) != 1 || p.Options.MaxDepth != 4 || p.Options.RootsLinux[0] != "/opt" ||
		p.Options.TimeLimitSec != DefaultTimeLimitSec || len(p.Options.ExcludesLinux) == 0 {
		t.Errorf("job: %+v params %+v", f.enq[0], p)
	}
	// A definition that cannot apply to the server's OS is skipped, not queued.
	rec = f.call(operatorP, "POST", "/api/v1/discovery/scans", ScanRequest{DefinitionIDs: []int64{winOnly}, ServerIDs: []int64{f.srv.ID}})
	if rec.Code != http.StatusAccepted || len(f.enq) != 1 || !strings.Contains(rec.Body.String(), "none of the chosen items") {
		t.Errorf("windows-only on linux: %d %s", rec.Code, rec.Body)
	}
	// Bad options are rejected.
	if rec := f.call(operatorP, "POST", "/api/v1/discovery/scans", ScanRequest{DefinitionIDs: []int64{javaID}, ServerIDs: []int64{f.srv.ID},
		Options: &Options{RootsLinux: []string{"relative/path"}}}); rec.Code != http.StatusBadRequest {
		t.Errorf("relative root: %d", rec.Code)
	}
	// Admin-only catalog edits; built-ins are read-only apart from enabled.
	if rec := f.call(operatorP, "POST", "/api/v1/discovery/definitions", Definition{Key: "mine"}); rec.Code != http.StatusForbidden {
		t.Errorf("operator create: %d", rec.Code)
	}
	rec = f.call(adminP, "POST", "/api/v1/discovery/definitions", Definition{Key: "acme", Name: "Acme", OSFamily: "any", Patterns: []string{"acme", "acme.exe"},
		VersionMethods: []VersionMethod{{Kind: MethodCommand, Arg: "--version", Regex: `(\d+\.\d+)`}}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := f.call(adminP, "PATCH", "/api/v1/discovery/definitions/"+itoa(javaID), map[string]any{"name": "x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("edit built-in: %d", rec.Code)
	}
	if rec := f.call(adminP, "DELETE", "/api/v1/discovery/definitions/"+itoa(javaID), nil); rec.Code != http.StatusConflict {
		t.Errorf("delete built-in: %d", rec.Code)
	}
	if rec := f.call(adminP, "POST", "/api/v1/discovery/definitions", Definition{Key: "bad", Name: "Bad", OSFamily: "any", Patterns: []string{"*"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("too broad pattern: %d", rec.Code)
	}
	// Findings endpoint.
	if rec := f.call(viewerP, "GET", "/api/v1/servers/"+itoa(f.srv.ID)+"/discovery", nil); rec.Code != http.StatusOK {
		t.Errorf("server findings: %d %s", rec.Code, rec.Body)
	}
	// Saved defaults round trip.
	if rec := f.call(adminP, "PUT", "/api/v1/discovery/defaults", Options{MaxDepth: 3, TimeLimitSec: 60}); rec.Code != http.StatusOK {
		t.Fatalf("put defaults: %d %s", rec.Code, rec.Body)
	}
	rec = f.call(viewerP, "GET", "/api/v1/discovery/defaults", nil)
	var o Options
	_ = json.Unmarshal(rec.Body.Bytes(), &o)
	if o.MaxDepth != 3 || o.TimeLimitSec != 60 || o.MaxFiles != DefaultMaxFiles {
		t.Errorf("defaults: %+v", o)
	}
}

func itoa(i int64) string { b, _ := json.Marshal(i); return string(b) }
