package reports

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/catalog"
	"github.com/wilminator/patchwright/internal/deploy"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// These tests need Postgres (PATCHWRIGHT_TEST_DATABASE_URL) and wipe the
// tables they use, so run them with -p 1 when other packages share the DB
// (go test -p 1 ./...).

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type fixture struct {
	t        *testing.T
	pg       *store.PG
	mux      *http.ServeMux
	g1, g2   int64 // groups "web" and "db"
	web, db  int64 // servers
	installJ int64
}

// resetCatalog recreates the catalog tables the way catalog's own tests do
// (Down with IF EXISTS, then Up), so the two test packages can share a
// database in either order.
func resetCatalog(t *testing.T, pg *store.PG) {
	ctx := context.Background()
	files, _ := fs.Glob(catalog.Migrations, "migrations/*.sql")
	for i := len(files) - 1; i >= 0; i-- {
		b, _ := fs.ReadFile(catalog.Migrations, files[i])
		_, down, _ := strings.Cut(string(b), "-- +goose Down")
		for _, stmt := range strings.Split(down, ";") {
			_, _ = pg.Pool().Exec(ctx, strings.Replace(stmt, "DROP TABLE", "DROP TABLE IF EXISTS", 1))
		}
	}
	for _, f := range files {
		b, _ := fs.ReadFile(catalog.Migrations, f)
		up, _, _ := strings.Cut(string(b), "-- +goose Down")
		if _, err := pg.Pool().Exec(ctx, up); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}

func newFixture(t *testing.T) *fixture {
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
	resetCatalog(t, pg)
	// Same goose version table as deploy's own tests, so whichever
	// package runs first, the other sees a consistent state.
	if err := store.RunGooseMigrations(ctx, pg.Pool(), deploy.Migrations, "migrations", "goose_deploy_test"); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pg.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`TRUNCATE servers, jobs, groups, audit_log, app_definitions, app_statuses,
		deployments, deployment_servers RESTART IDENTITY CASCADE`)

	f := &fixture{t: t, pg: pg}
	mkGroup := func(name string) int64 {
		g, err := pg.CreateGroup(ctx, model.Group{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	f.g1, f.g2 = mkGroup("web"), mkGroup("db")
	mkServer := func(name string, g int64) int64 {
		// Membership is set through UpdateGroup: CreateServer with
		// GroupIDs currently fails in store (untyped $1 in
		// setServerGroups), which is outside this package.
		s, err := pg.CreateServer(ctx, model.Server{Name: name, Address: name, Transports: []string{"ssh"}})
		if err != nil {
			t.Fatal(err)
		}
		grp, err := pg.GetGroup(ctx, g)
		if err != nil {
			t.Fatal(err)
		}
		grp.ServerIDs = append(grp.ServerIDs, s.ID)
		if _, err := pg.UpdateGroup(ctx, grp); err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	f.web, f.db = mkServer("web1", f.g1), mkServer("db1", f.g2)

	pk := func(name, ver string) model.Package {
		return model.Package{Name: name, Version: ver, Arch: "x86_64", Source: "rpm"}
	}
	scan := func(ctx context.Context, id int64, r store.ScanResult) {
		t.Helper()
		if err := pg.SaveScanResult(ctx, id, r); err != nil {
			t.Fatal(err)
		}
	}
	base := store.ScanResult{OSFamily: "linux", OSName: "RHEL", OSVersion: "9.3", Driver: "dnf",
		Packages: []model.Package{pk("openssl", "3.0.7"), pk("kernel", "5.14.0-362")}}
	scan(ctx, f.web, base)
	scan(ctx, f.db, base)

	job, err := pg.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: f.web, RequestedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	f.installJ = job.ID
	up := base
	up.Packages = []model.Package{pk("openssl", "3.0.8"), pk("kernel", "5.14.0-427"), pk("=HYPERLINK(1)", "1")}
	up.Updates = []model.Update{
		{Name: "curl", CurrentVersion: "7.76", NewVersion: "7.77", Arch: "x86_64", Security: true, Severity: "Critical"},
		{Name: "vim", CurrentVersion: "8", NewVersion: "9", Arch: "x86_64"},
	}
	up.RebootRequired = true
	scan(store.WithJobID(ctx, job.ID), f.web, up)
	dbUp := base
	dbUp.Updates = []model.Update{{Name: "postgresql", NewVersion: "16.2", Security: true, Severity: "Important"}}
	scan(ctx, f.db, dbUp)

	// Job timing and an old scan on db1 for the compliance report.
	exec(`UPDATE jobs SET status='succeeded', created_at=$2::timestamptz, started_at=$2::timestamptz + interval '10 s',
		finished_at=$2::timestamptz + interval '70 s' WHERE id=$1`, job.ID, now.Add(-2*time.Hour))
	if _, err := pg.CreateJob(ctx, model.Job{Kind: model.JobScan, ServerID: f.db, RequestedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE servers SET last_scan_at = $2 WHERE id = $1`, f.db, now.Add(-48*time.Hour))
	exec(`UPDATE servers SET last_scan_at = $2 WHERE id = $1`, f.web, now.Add(-1*time.Hour))

	// Third-party app on web1 with a newer version available.
	exec(`INSERT INTO app_definitions (id, key, name, os_family, detect_kind, detect_target)
		VALUES (1, 'chrome', 'Google Chrome', 'linux', 'package_name', 'google-chrome-stable')`)
	exec(`INSERT INTO app_statuses (server_id, app_id, installed_version, latest_version, update_available)
		VALUES ($1, 1, '120.0', '121.0', true)`, f.web)

	// One deployment over both servers: web1 done (rebooted), db1 failed.
	exec(`INSERT INTO deployments (id, plan, status, started_by, created_at, started_at, finished_at)
		VALUES (1, '{"name":"weekly"}', 'failed', 'alice', $1::timestamptz, $1::timestamptz, $1::timestamptz + interval '1 hour')`, now.Add(-3*time.Hour))
	exec(`INSERT INTO deployment_servers (deployment_id, server_id, position, wave, stage, rebooted)
		VALUES (1, $1, 0, 0, 'done', true), (1, $2, 1, 0, 'failed', false)`, f.web, f.db)

	for _, e := range []model.AuditEntry{
		{Actor: "alice", Action: "job.install", Target: "server:1", At: now.Add(-2 * time.Hour)},
		{Actor: "alice", Action: "job.scan", Target: "server:2", At: now.Add(-90 * time.Minute)},
		{Actor: "bob", Action: "server.create", Target: "server:2", At: now.Add(-30 * time.Hour)},
	} {
		if err := pg.Audit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	f.mux = http.NewServeMux()
	(&Handler{DB: pg.Pool(), History: pg, Now: func() time.Time { return now }}).Routes(f.mux)
	return f
}

var (
	admin  = auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	nobody = auth.Principal{Username: "nobody"}
)

func (f *fixture) webViewer() auth.Principal {
	return auth.Principal{Username: "w", GroupRoles: map[int64]model.Role{f.g1: model.RoleViewer}}
}

func (f *fixture) get(p auth.Principal, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

type page struct {
	Items      []map[string]any `json:"items"`
	NextCursor string           `json:"next_cursor"`
	Totals     []map[string]any `json:"totals"`
	Summary    map[string]int   `json:"summary"`
}

func (f *fixture) json(p auth.Principal, path string) page {
	f.t.Helper()
	rec := f.get(p, path)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	var pg page
	if err := json.Unmarshal(rec.Body.Bytes(), &pg); err != nil {
		f.t.Fatal(err)
	}
	return pg
}

func (f *fixture) csv(p auth.Principal, path string) [][]string {
	f.t.Helper()
	rec := f.get(p, path)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		f.t.Fatalf("content type %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment; filename=") || !strings.Contains(cd, "20261210.csv") {
		f.t.Fatalf("content disposition %q", cd)
	}
	recs, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		f.t.Fatal(err)
	}
	return recs
}

// names collects one field of every item, for compact assertions.
func names(items []map[string]any, field string) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, toString(it[field]))
	}
	return out
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func TestSoftwareReport(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/software")
	if len(all.Items) != 6 { // web1: 3 packages + 1 app; db1: 2 packages
		t.Fatalf("admin sees %d rows: %v", len(all.Items), names(all.Items, "name"))
	}
	web := f.json(f.webViewer(), "/api/v1/reports/software")
	if got := strings.Join(names(web.Items, "server_name"), ","); got != "web1,web1,web1,web1" {
		t.Fatalf("group viewer rows: %s", got)
	}
	app := f.json(admin, "/api/v1/reports/software?kind=app")
	if len(app.Items) != 1 || app.Items[0]["version"] != "120.0" || app.Items[0]["available_version"] != "121.0" {
		t.Fatalf("app rows: %v", app.Items)
	}
	if got := f.json(admin, "/api/v1/reports/software?q=ssl&server_id=1"); len(got.Items) != 1 || got.Items[0]["version"] != "3.0.8" {
		t.Fatalf("filtered: %v", got.Items)
	}
	// Paging: 6 rows, 4 per page.
	p1 := f.json(admin, "/api/v1/reports/software?limit=4")
	p2 := f.json(admin, "/api/v1/reports/software?limit=4&cursor="+p1.NextCursor)
	if len(p1.Items) != 4 || p1.NextCursor == "" || len(p2.Items) != 2 || p2.NextCursor != "" {
		t.Fatalf("paging: %d/%q then %d/%q", len(p1.Items), p1.NextCursor, len(p2.Items), p2.NextCursor)
	}
	// CSV: header, every row, formula cells defused.
	recs := f.csv(admin, "/api/v1/reports/software?format=csv")
	if strings.Join(recs[0], ",") != "server_id,server_name,os_family,kind,name,version,arch,source,available_version,checked_at" || len(recs) != 7 {
		t.Fatalf("csv: %v", recs)
	}
	found := false
	for _, r := range recs {
		if r[4] == "'=HYPERLINK(1)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("formula cell not neutralized: %v", recs)
	}
	if rec := f.get(nobody, "/api/v1/reports/software"); rec.Code != http.StatusForbidden {
		t.Fatalf("user without roles: %d", rec.Code)
	}
	if rec := f.get(f.webViewer(), "/api/v1/reports/software?group_id=2"); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign group: %d", rec.Code)
	}
	if rec := f.get(admin, "/api/v1/reports/software?format=xml"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format: %d", rec.Code)
	}
}

func TestSoftwareSummary(t *testing.T) {
	f := newFixture(t)
	got := f.json(admin, "/api/v1/reports/software/summary?q=kernel")
	// kernel 5.14.0-362 on db1, 5.14.0-427 on web1: two versions.
	if len(got.Items) != 2 || got.Items[0]["versions"] != 2.0 || got.Items[0]["servers"] != 1.0 {
		t.Fatalf("summary: %v", got.Items)
	}
	web := f.json(f.webViewer(), "/api/v1/reports/software/summary?q=kernel")
	if len(web.Items) != 1 || web.Items[0]["version"] != "5.14.0-427" || web.Items[0]["versions"] != 1.0 {
		t.Fatalf("scoped summary: %v", web.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/software/summary?format=csv&q=openssl")
	if len(recs) != 3 || recs[0][3] != "servers" {
		t.Fatalf("csv: %v", recs)
	}
}

func TestUpdateHistoryReport(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/update-history")
	// 2 baselines + web1 (openssl upgraded, kernel upgraded, =HYPERLINK installed).
	if len(all.Items) != 5 {
		t.Fatalf("history: %v", all.Items)
	}
	web := f.json(f.webViewer(), "/api/v1/reports/update-history?change=upgraded")
	if got := strings.Join(names(web.Items, "name"), ","); got != "kernel,openssl" && got != "openssl,kernel" {
		t.Fatalf("scoped history: %v", web.Items)
	}
	for _, it := range web.Items {
		if it["job_id"] != float64(f.installJ) {
			t.Fatalf("job id: %v", it)
		}
	}
	if got := f.json(f.webViewer(), "/api/v1/reports/update-history?server_id=2"); len(got.Items) != 0 {
		t.Fatalf("foreign server leaked: %v", got.Items)
	}
	if got := f.json(admin, "/api/v1/reports/update-history?since=2099-01-01"); len(got.Items) != 0 {
		t.Fatalf("since filter: %v", got.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/update-history?format=csv&q=openssl")
	if len(recs) != 2 || recs[1][4] != "upgraded" || recs[1][7] != "3.0.7" || recs[1][8] != "3.0.8" {
		t.Fatalf("csv: %v", recs)
	}
	if rec := f.get(admin, "/api/v1/reports/update-history?since=yesterday"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad since: %d", rec.Code)
	}
}

func TestAvailableUpdatesReport(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/available-updates")
	if len(all.Items) != 4 || len(all.Totals) != 2 { // curl, vim, chrome on web1; postgresql on db1
		t.Fatalf("updates: %v totals %v", all.Items, all.Totals)
	}
	for _, tot := range all.Totals {
		if tot["server_name"] == "web1" && (tot["total"] != 3.0 || tot["security"] != 1.0 || tot["critical"] != 1.0 || tot["apps"] != 1.0) {
			t.Fatalf("web1 totals: %v", tot)
		}
	}
	sec := f.json(f.webViewer(), "/api/v1/reports/available-updates?security_only=true")
	if len(sec.Items) != 1 || sec.Items[0]["name"] != "curl" || len(sec.Totals) != 1 {
		t.Fatalf("scoped security: %v %v", sec.Items, sec.Totals)
	}
	byGroup := f.json(admin, "/api/v1/reports/available-updates?group_id=2")
	if len(byGroup.Items) != 1 || byGroup.Items[0]["severity"] != "Important" {
		t.Fatalf("group filter: %v", byGroup.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/available-updates?format=csv&severity=critical")
	if len(recs) != 2 || recs[1][3] != "curl" || recs[1][7] != "true" {
		t.Fatalf("csv: %v", recs)
	}
}

func TestJobsReports(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/jobs")
	if len(all.Items) != 2 {
		t.Fatalf("jobs: %v", all.Items)
	}
	install := f.json(admin, "/api/v1/reports/jobs?kind=install&status=succeeded&requested_by=alice")
	if len(install.Items) != 1 || install.Items[0]["duration_seconds"] != 60.0 || install.Items[0]["wait_seconds"] != 10.0 {
		t.Fatalf("install job: %v", install.Items)
	}
	if got := f.json(f.webViewer(), "/api/v1/reports/jobs"); len(got.Items) != 1 || got.Items[0]["server_name"] != "web1" {
		t.Fatalf("scoped jobs: %v", got.Items)
	}
	sum := f.json(admin, "/api/v1/reports/jobs/summary?kind=install")
	if len(sum.Items) != 1 || sum.Items[0]["day"] != "2026-12-10" || sum.Items[0]["count"] != 1.0 || sum.Items[0]["avg_duration_seconds"] != 60.0 {
		t.Fatalf("summary: %v", sum.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/jobs?format=csv&kind=install")
	if len(recs) != 2 || recs[0][10] != "duration_seconds" || recs[1][10] != "60" {
		t.Fatalf("csv: %v", recs)
	}
}

func TestDeploymentsReport(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/deployments")
	if len(all.Items) != 1 {
		t.Fatalf("deployments: %v", all.Items)
	}
	d := all.Items[0]
	if d["plan_name"] != "weekly" || d["servers"] != 2.0 || d["done"] != 1.0 || d["failed"] != 1.0 ||
		d["rebooted"] != 1.0 || d["duration_seconds"] != 3600.0 {
		t.Fatalf("deployment: %v", d)
	}
	web := f.json(f.webViewer(), "/api/v1/reports/deployments")
	if len(web.Items) != 1 || web.Items[0]["servers"] != 1.0 || web.Items[0]["failed"] != 0.0 {
		t.Fatalf("scoped deployment counts: %v", web.Items)
	}
	noGroups := auth.Principal{GroupRoles: map[int64]model.Role{999: model.RoleViewer}}
	if got := f.json(noGroups, "/api/v1/reports/deployments"); len(got.Items) != 0 {
		t.Fatalf("deployment visible without servers: %v", got.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/deployments?format=csv&status=failed")
	if len(recs) != 2 || recs[1][1] != "weekly" {
		t.Fatalf("csv: %v", recs)
	}
}

func TestUserActivityReport(t *testing.T) {
	f := newFixture(t)
	if rec := f.get(f.webViewer(), "/api/v1/reports/user-activity"); rec.Code != http.StatusForbidden {
		t.Fatalf("group viewer: %d", rec.Code)
	}
	groupAdmin := auth.Principal{GroupRoles: map[int64]model.Role{f.g1: model.RoleAdmin}}
	if rec := f.get(groupAdmin, "/api/v1/reports/user-activity/summary"); rec.Code != http.StatusForbidden {
		t.Fatalf("group admin: %d", rec.Code)
	}
	all := f.json(admin, "/api/v1/reports/user-activity")
	if len(all.Items) != 3 {
		t.Fatalf("activity: %v", all.Items)
	}
	jobs := f.json(admin, "/api/v1/reports/user-activity?action=job.*&since=2026-12-10")
	if len(jobs.Items) != 2 {
		t.Fatalf("prefix filter: %v", jobs.Items)
	}
	sum := f.json(admin, "/api/v1/reports/user-activity/summary?actor=alice")
	if len(sum.Items) != 2 || sum.Items[0]["count"] != 1.0 {
		t.Fatalf("summary: %v", sum.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/user-activity?format=csv&actor=bob")
	if len(recs) != 2 || recs[1][3] != "server.create" {
		t.Fatalf("csv: %v", recs)
	}
}

func TestComplianceReport(t *testing.T) {
	f := newFixture(t)
	all := f.json(admin, "/api/v1/reports/compliance")
	if all.Summary["servers"] != 2 || all.Summary["compliant"] != 0 {
		t.Fatalf("summary: %v", all.Summary)
	}
	byName := map[string]map[string]any{}
	for _, it := range all.Items {
		byName[it["server_name"].(string)] = it
	}
	// web1: 1 security update, reboot required. db1: scan 48h old, 1 security update.
	if r := toString(byName["web1"]["reasons"]); !strings.Contains(r, "reboot required") || !strings.Contains(r, "1 security updates") {
		t.Fatalf("web1 reasons: %s", r)
	}
	if r := toString(byName["db1"]["reasons"]); !strings.Contains(r, "last scan 48h ago") {
		t.Fatalf("db1 reasons: %s", r)
	}
	relaxed := f.json(admin, "/api/v1/reports/compliance?max_security=1&allow_reboot_pending=true&compliant=true")
	if len(relaxed.Items) != 1 || relaxed.Items[0]["server_name"] != "web1" || relaxed.Summary["compliant"] != 1 {
		t.Fatalf("relaxed: %v %v", relaxed.Items, relaxed.Summary)
	}
	loose := f.json(admin, "/api/v1/reports/compliance?max_scan_age_hours=72&max_security=1&allow_reboot_pending=true")
	if loose.Summary["compliant"] != 2 {
		t.Fatalf("loose: %v", loose.Summary)
	}
	web := f.json(f.webViewer(), "/api/v1/reports/compliance")
	if len(web.Items) != 1 || web.Summary["servers"] != 1 {
		t.Fatalf("scoped: %v", web.Items)
	}
	recs := f.csv(admin, "/api/v1/reports/compliance?format=csv")
	if len(recs) != 3 || recs[0][10] != "compliant" || recs[1][10] != "false" {
		t.Fatalf("csv: %v", recs)
	}
	if rec := f.get(admin, "/api/v1/reports/compliance?max_security=-1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad threshold: %d", rec.Code)
	}
}

func TestScope(t *testing.T) {
	if Scope(admin) != nil {
		t.Fatal("global role must mean unrestricted")
	}
	if s := Scope(nobody); s == nil || len(s) != 0 {
		t.Fatalf("no roles must mean empty scope, got %v", s)
	}
}
