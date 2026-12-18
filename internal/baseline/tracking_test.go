package baseline

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func pkg(name, version string) model.Package {
	return model.Package{Name: name, Version: version, Arch: "amd64", Source: "dpkg"}
}

func entry(name, version string) Entry { return Entry{Name: name, Arch: "amd64", Version: version} }

// A follower ignores tracked packages it does not have, is only told about
// newer ones, and installs what it is behind on.
func TestEvaluateTracking(t *testing.T) {
	src := Source{Name: "web", Rev: 3, Kind: KindTracking, Entries: []Entry{
		entry("curl", "8.6"), entry("nginx", "1.26"), entry("redis", "7.0"), entry("zsh", "5.9"), entry("new-dep", "2")}}
	installed := []model.Package{pkg("curl", "8.5"), pkg("nginx", "1.28"), pkg("zsh", "5.9")}
	ups := []model.Update{{Name: "curl", NewVersion: "8.6", Arch: "amd64"}, {Name: "new-dep", NewVersion: "2", Arch: "amd64"}}
	var got []string
	for _, d := range Evaluate([]Source{src}, installed, ups, []Hold{{Name: "nginx"}}) {
		got = append(got, fmt.Sprintf("%s=%s", d.Name, d.Action))
		if d.Alert {
			t.Errorf("%s alerts", d.Name)
		}
	}
	if s := strings.Join(got, " "); s != "curl=install new-dep=install nginx=newer zsh=ok" {
		t.Errorf("tracking: %s", s)
	}
	// A hand-written baseline still blocks on a missing package, also when
	// a tracking baseline names it too.
	std := Source{Name: "hand", Rev: 1, Kind: KindStandard, Entries: []Entry{entry("redis", "7.0")}}
	for _, order := range [][]Source{{src, std}, {std, src}} {
		if b := Blocked(Evaluate(order, installed, ups, nil)); len(b) != 1 || b[0].Name != "redis" {
			t.Errorf("standard baseline must still block: %+v", b)
		}
	}
}

func TestTrackedStageItemsAndLevel(t *testing.T) {
	entries := []Entry{entry("curl", "8.6"), entry("nginx", "1.26"), entry("redis", "7.0"), entry("zsh", "5.9"), entry("held", "2")}
	installed := []model.Package{pkg("curl", "8.5"), pkg("nginx", "1.28"), pkg("zsh", "5.9"), pkg("held", "1")}
	var got []string
	for _, i := range trackedStageItems(entries, installed, nil, []Hold{{Name: "held"}}) {
		got = append(got, i.Name)
	}
	if strings.Join(got, ",") != "curl" {
		t.Errorf("stage items: %v", got)
	}
	if behind, ahead := compareLevel(entries, installed, nil, true); behind != 2 || ahead != 1 {
		t.Errorf("tracked level: behind %d ahead %d", behind, ahead)
	}
	if behind, _ := compareLevel(entries, installed, nil, false); behind != 3 {
		t.Errorf("standard level counts the missing package: %d", behind)
	}
}

func TestEntriesForRelease(t *testing.T) {
	es := []Entry{{Name: "a", Version: "1", OS: "ubuntu-24.04"}, {Name: "a", Version: "2", OS: "ol-9"}, {Name: "b", Version: "3"}}
	for _, c := range []struct {
		srv  model.Server
		want int
	}{
		{model.Server{OSID: "ubuntu", OSVersion: "24.04"}, 2},
		{model.Server{OSID: "ol", OSVersion: "9.5"}, 2},
		{model.Server{OSID: "debian", OSVersion: "12"}, 1},
		{model.Server{}, 3},
	} {
		if got := EntriesFor(es, c.srv); len(got) != c.want {
			t.Errorf("%s %s: %+v", c.srv.OSID, c.srv.OSVersion, got)
		}
	}
	if err := ValidateEntries(KindStandard, []Entry{{Name: "a", Version: "1", OS: "ol-9"}, {Name: "a", Version: "2", OS: "ol-8"}}); err != nil {
		t.Errorf("one package per release is allowed: %v", err)
	}
	b := Baseline{Name: "t"}
	if p := Problems(b, es[:2], model.Server{OSID: "debian", OSVersion: "12"}); len(p) != 1 || p[0].Code != "baseline_entries_foreign" {
		t.Errorf("no versions for the release: %+v", p)
	}
}

func TestTrackingLevelCapture(t *testing.T) {
	svc := &Service{Servers: fakeServers{pk: map[int64][]model.Package{
		1: {pkg("curl", "8.5")}, 2: {pkg("curl", "8.6")}, 3: {pkg("curl", "7.0")},
		4: {{Name: "KB1", Source: "hotfix"}, {Name: "7-Zip", Version: "24", Source: "registry"}},
	}}}
	lx := func(id int64, v string) model.Server {
		return model.Server{ID: id, OSFamily: "linux", OSID: "ubuntu", OSVersion: v}
	}
	got, err := svc.level(context.Background(), Baseline{}, []model.Server{lx(1, "24.04"), lx(2, "24.04"), lx(3, "22.04"),
		{ID: 4, OSFamily: "windows", OSID: "windows", OSVersion: "10.0.26100"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{Name: "KB1", Version: "KB1", OS: "windows-10.0.26100"},
		{Name: "curl", Arch: "amd64", Version: "7.0", OS: "ubuntu-22.04"}, {Name: "curl", Arch: "amd64", Version: "8.6", OS: "ubuntu-24.04"}}
	if !sameEntries(got, want) {
		t.Errorf("level: %+v", got)
	}
}

func TestWindowsUpdatesInLevel(t *testing.T) {
	win := model.Server{ID: 1, OSFamily: "windows", OSID: "windows", OSVersion: "10.0.26100"}
	os := "windows-10.0.26100"
	level := []Entry{{Name: "KB1", Version: "KB1", OS: os}}
	last := []Entry{{Name: "KB1", Version: "KB1", OS: os}, {Name: "KB2", Version: "KB2", OS: os}}
	got := windowsUpdates(level, last, []model.Server{win}, map[int64][]model.Update{1: {{Name: "Defender", KB: "KB3"}}, 9: {{KB: "KB4"}}})
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "KB1,KB2,KB3" {
		t.Errorf("windows level: %v", names)
	}
}

// Defender's definitions are not part of a level: the followers could never reach it.
func TestWindowsUpdatesLeaveOutDefinitions(t *testing.T) {
	win := model.Server{ID: 1, OSFamily: "windows", OSID: "windows", OSVersion: "10.0.26100"}
	os := "windows-10.0.26100"
	level := []Entry{{Name: "KB1", Version: "KB1", OS: os}}
	last := []Entry{{Name: "KB1", Version: "KB1", OS: os}, {Name: "KB2267602", Version: "KB2267602", OS: os}}
	installed := map[int64][]model.Update{1: {
		{Name: "KB2267602", KB: "KB2267602", Title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.407.444.0)"},
		{Name: "KB7", KB: "KB7", Title: "Some other definition update"},
		{Name: "KB3", KB: "KB3", Title: "2026-12 Cumulative Update for Windows"}}}
	got := windowsUpdates(level, last, []model.Server{win}, installed)
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "KB1,KB3" {
		t.Errorf("windows level: %v", names)
	}
}

func TestPGTracking(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("blt_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg, _ := pgxpool.ParseConfig(url)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, q := range []string{
		"CREATE TABLE servers (id bigserial PRIMARY KEY)", "CREATE TABLE groups (id bigserial PRIMARY KEY)",
		"INSERT INTO servers DEFAULT VALUES", "INSERT INTO servers DEFAULT VALUES", "INSERT INTO servers DEFAULT VALUES",
		"INSERT INTO groups DEFAULT VALUES",
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunGooseMigrations(ctx, pool, Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	st := NewStore(pool)
	lx := func(id int64) model.Server {
		return model.Server{ID: id, OSFamily: "linux", OSID: "ubuntu", OSVersion: "24.04"}
	}
	fs := fakeServers{
		srv: map[int64]model.Server{1: lx(1), 2: lx(2), 3: lx(3)},
		pk:  map[int64][]model.Package{1: {pkg("curl", "8.5")}, 2: {pkg("curl", "8.5"), pkg("zsh", "5.9")}},
	}
	svc := &Service{Store: st, Servers: fs}

	if _, err := svc.CreateTracking(ctx, Baseline{Name: "none"}, []int64{3}, nil, "a"); err != errNoLevel {
		t.Fatalf("unscanned source: %v", err)
	}
	b, err := svc.CreateTracking(ctx, Baseline{Name: "t"}, []int64{2}, []int64{1}, "a") // the fake group holds server 1
	if err != nil || b.Kind != KindTracking || b.Sources != 2 || b.LatestRev != 1 || b.OSFamily != "linux" {
		t.Fatalf("create: %+v %v", b, err)
	}
	publish := func(patched ...int64) []Published {
		t.Helper()
		done := map[int64][]model.Update{}
		for _, id := range patched {
			done[id] = nil
		}
		p, err := svc.PublishTracking(ctx, 7, done)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := publish(1); len(p) != 0 {
		t.Fatalf("an unchanged level publishes nothing: %v", p)
	}
	fs.pk[1] = []model.Package{pkg("curl", "8.6")}
	if p := publish(3); len(p) != 0 {
		t.Fatalf("a deployment that patched no source publishes nothing: %v", p)
	}
	if p := publish(1); len(p) != 1 || p[0].Rev != 2 || !p[0].Approved {
		t.Fatalf("publish: %v", p)
	}
	if r, _ := st.GetRevision(ctx, b.ID, 0); len(r.Entries) != 2 || r.Entries[0].Version != "8.6" || r.Entries[1].Name != "zsh" {
		t.Fatalf("the revision is the full level: %+v", r.Entries)
	}
	gid := int64(1)
	if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, GroupID: &gid}); err != nil {
		t.Fatal(err)
	}
	if l, err := svc.Level(ctx, b); err != nil || l.Rev != 2 || l.Current != 1 || l.Total != 1 {
		t.Fatalf("level: %+v %v", l, err)
	}
	// A cached file the next revision still names is carried forward.
	sha := strings.Repeat("c", 64)
	if _, err := pool.Exec(ctx, `INSERT INTO baseline_cache_files (sha256, name, package, version, arch, size_bytes) VALUES ($1, 'zsh.deb', 'zsh', '5.9', 'amd64', 1)`, sha); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO baseline_cache_refs (baseline_id, rev, sha256) VALUES ($1, 2, $2)`, b.ID, sha); err != nil {
		t.Fatal(err)
	}
	fs.pk[1] = []model.Package{pkg("curl", "8.7")}
	if p := publish(1); len(p) != 1 || p[0].Rev != 3 {
		t.Fatalf("publish: %v", p)
	}
	if files, _ := st.CacheForRevision(ctx, b.ID, 3); len(files) != 1 {
		t.Fatalf("cache refs not carried: %v", files)
	}
	// The API: nobody edits the versions or adds a source.
	mux := http.NewServeMux()
	(&API{Svc: svc}).Routes(mux)
	call := func(method, path, body string) int {
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader(body))
		req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Username: "a", Roles: []model.Role{model.RoleAdmin}}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	bid := fmt.Sprintf("/baselines/%d", b.ID)
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/baselines", `{"name":"api","kind":"tracking","source_server_ids":[1]}`, 201},
		{"POST", "/baselines", `{"name":"api2","kind":"tracking","source_server_ids":[3]}`, 400},
		{"POST", "/baselines", `{"name":"api3","kind":"tracking","source_server_ids":[1],"entries":[{"name":"x","version":"1"}]}`, 400},
		{"POST", "/baselines", `{"name":"api4","kind":"standard","source_server_ids":[1],"entries":[{"name":"x","version":"1"}]}`, 400},
		{"POST", bid + "/revisions", `{"entries":[{"name":"curl","version":"1"}]}`, 409},
		{"PATCH", bid, `{"auto_publish":{"source_group_id":1,"require_approval":false}}`, 400},
		{"PATCH", bid, `{"require_approval":false}`, 200},
		{"POST", bid + "/sources", `{}`, 405},
		{"GET", bid + "/sources", "", 200},
		{"GET", bid + "/levels", "", 200},
		{"GET", "/baselines/levels", "", 200},
		{"DELETE", bid + "/sources/99", "", 404},
	} {
		if got := call(c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s %s: %d, want %d", c.method, c.path, c.body, got, c.want)
		}
	}

	// Drop the one the API made: server 1 is its source too.
	if _, err := pool.Exec(ctx, "DELETE FROM baselines WHERE name = 'api'"); err != nil {
		t.Fatal(err)
	}

	// Sources only shrink; with none left nothing more is published.
	for _, id := range []int64{1, 2} {
		if err := st.RemoveSource(ctx, b.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	fs.pk[1] = []model.Package{pkg("curl", "9.0")}
	if p := publish(1, 2); len(p) != 0 {
		t.Fatalf("no sources left: %v", p)
	}
	if got, _ := st.GetBaseline(ctx, b.ID); got.Sources != 0 || got.LatestRev != 3 {
		t.Fatalf("baseline: %+v", got)
	}
}
