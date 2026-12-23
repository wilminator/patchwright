package cveindex

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func TestSyncAndServerCVEs(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pg, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.RunGooseMigrations(ctx, pg.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Pool().Exec(ctx, `DELETE FROM cve_fixes; DELETE FROM cve_records; DELETE FROM cve_advisory_sync; DELETE FROM cve_exploits; DELETE FROM msrc_kb_cves; DELETE FROM msrc_sync`)

	// Only packages installed somewhere are kept.
	row, err := pg.CreateServer(ctx, model.Server{Name: "cve-test-ubuntu", Address: "10.0.0.8", Port: 22, Transports: []string{"ssh"}})
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteServer(ctx, row.ID)
	if _, err := pg.Pool().Exec(ctx, `INSERT INTO server_packages (server_id, name, version, arch, source) VALUES ($1,'liblzma5','5.2.4-1ubuntu1','amd64','dpkg')`, row.ID); err != nil {
		t.Fatal(err)
	}
	// A zip holding the real advisories, as OSV's bulk export does.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for _, n := range []string{"OSV-UBUNTU-CVE-2024-3094.json", "OSV-USN-6000-1.json"} {
		b, _ := os.ReadFile("testdata/" + n)
		w, _ := zw.Create(n)
		w.Write(b)
	}
	zw.Close()
	rec, _ := os.ReadFile("testdata/CVE-2024-3094.json")
	mux := http.NewServeMux()
	mux.HandleFunc("/osv.zip", func(w http.ResponseWriter, r *http.Request) { w.Write(zb.Bytes()) })
	mux.HandleFunc("/msrc/2024-Nov", func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile("testdata/msrc-sample.json")
		w.Write(b)
	})
	mux.HandleFunc("/edb.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("id,description,platform,type,verified,codes\n52000,\"xz backdoor PoC\",linux,remote,1,CVE-2024-3094\n"))
	})
	mux.HandleFunc("/cves/2024/3xxx/CVE-2024-3094.json", func(w http.ResponseWriter, r *http.Request) { w.Write(rec) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	svc := &Service{Store: NewStore(pg.Pool()), HTTP: srv.Client(), OSVUbuntu: srv.URL + "/osv.zip", CVEBaseURL: srv.URL + "/cves", ExploitDBURL: srv.URL + "/edb.csv", MSRCURL: srv.URL + "/msrc"}
	if err := svc.SyncUbuntu(ctx, []string{"Ubuntu:20.04:LTS"}); err != nil {
		t.Fatal(err)
	}
	stt, _ := svc.Store.SyncStatuses(ctx)
	if len(stt) != 1 || stt[0].FixCount == 0 {
		t.Fatalf("%+v", stt)
	}
	if fx, _ := svc.Store.FixesFor(ctx, "Ubuntu:20.04:LTS", []string{"xz-utils", "linux-image-generic", "liblzma-dev"}); len(fx) != 0 {
		t.Fatalf("fixes for packages nobody runs were kept: %+v", fx)
	}
	srvr := model.Server{OSID: "ubuntu", OSVersion: "20.04"}
	pk := []model.Package{{Name: "liblzma5", Version: "5.2.4-1ubuntu1", Arch: "amd64", Source: "dpkg"}}
	got, err := svc.ForServer(ctx, srvr, pk)
	if err != nil {
		t.Fatal(err)
	}
	var hit *ServerCVE
	for i := range got {
		if got[i].CVE == "CVE-2024-3094" {
			hit = &got[i]
		}
	}
	if hit == nil || hit.FixedIn != "5.2.4-1ubuntu1.1" {
		t.Fatalf("xz CVE not reported: %+v", got)
	}
	if n, err := svc.SyncExploitDB(ctx); err != nil || n != 1 {
		t.Fatalf("exploit sync: %d %v", n, err)
	}
	got, _ = svc.ForServer(ctx, srvr, pk)
	var flagged bool
	for _, g := range got {
		if g.CVE == "CVE-2024-3094" && len(g.Exploits) == 1 && g.Exploits[0].EDBID == "52000" {
			flagged = true
		}
	}
	if !flagged {
		t.Fatalf("exploit flag missing: %+v", got)
	}
	svc.Enrich(ctx, []string{"CVE-2024-3094"})
	got, _ = svc.ForServer(ctx, srvr, pk)
	for _, g := range got {
		if g.CVE == "CVE-2024-3094" && (g.CVSS != 10 || g.Description == "") {
			t.Fatalf("not enriched: %+v", g)
		}
	}
	// Microsoft data: November exists, October answers 404 and is skipped.
	if n, err := svc.SyncMSRC(ctx, []string{"2024-Nov", "2024-Oct"}); err != nil || n != 1 {
		t.Fatalf("msrc: %d %v", n, err)
	}
	kb, err := svc.Store.CVEsForKBs(ctx, []string{"KB5048654", "KB1"})
	if err != nil || len(kb["KB5048654"]) != 1 || kb["KB5048654"][0].CVE != "CVE-2024-43451" || !kb["KB5048654"][0].Exploited {
		t.Fatalf("%v %+v", err, kb)
	}
	// Patched package: no finding.
	pk[0].Version = "5.2.4-1ubuntu1.1"
	if got, _ := svc.ForServer(ctx, srvr, pk); len(got) != 0 {
		t.Fatalf("patched package flagged: %+v", got)
	}
	// A failed sync keeps the fixes.
	bad := &Service{Store: svc.Store, HTTP: srv.Client(), OSVUbuntu: srv.URL + "/missing.zip"}
	if err := bad.SyncUbuntu(ctx, []string{"Ubuntu:20.04:LTS"}); err == nil {
		t.Fatal("expected failure")
	}
	pk[0].Version = "5.2.4-1ubuntu1"
	if got, _ := svc.ForServer(ctx, srvr, pk); len(got) == 0 {
		t.Fatal("fixes lost after failed sync")
	}
}

func TestRefreshOnlyWhatWasImported(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pg, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.RunGooseMigrations(ctx, pg.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Pool().Exec(ctx, `DELETE FROM cve_fixes; DELETE FROM cve_records; DELETE FROM cve_advisory_sync; DELETE FROM cve_exploits; DELETE FROM cve_exploit_sync; DELETE FROM msrc_kb_cves; DELETE FROM msrc_sync`)

	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	b, _ := os.ReadFile("testdata/OSV-UBUNTU-CVE-2024-3094.json")
	w, _ := zw.Create("a.json")
	w.Write(b)
	zw.Close()
	hits := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/osv.zip", func(w http.ResponseWriter, r *http.Request) { hits["osv"]++; w.Write(zb.Bytes()) })
	mux.HandleFunc("/msrc/", func(w http.ResponseWriter, r *http.Request) {
		hits["msrc"]++
		if r.URL.Path == "/msrc/"+RecentMonths(time.Now(), 1)[0] {
			sample, _ := os.ReadFile("testdata/msrc-sample.json")
			w.Write(sample)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/edb.csv", func(w http.ResponseWriter, r *http.Request) {
		hits["edb"]++
		w.Write([]byte("id,description,platform,type,verified,codes\n52000,\"PoC\",linux,remote,1,CVE-2024-3094\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc := &Service{Store: NewStore(pg.Pool()), HTTP: srv.Client(), OSVUbuntu: srv.URL + "/osv.zip", ExploitDBURL: srv.URL + "/edb.csv", MSRCURL: srv.URL + "/msrc"}

	// Nothing was ever imported: nothing is downloaded.
	svc.Refresh(ctx, time.Now().Add(48*time.Hour), 20*time.Hour)
	if len(hits) != 0 {
		t.Fatalf("downloaded data nobody imported: %v", hits)
	}
	// Import each feed once.
	if err := svc.SyncAdvisories(ctx, []string{"Ubuntu:20.04:LTS"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SyncExploitDB(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SyncMSRC(ctx, RecentMonths(time.Now(), 1)); err != nil {
		t.Fatal(err)
	}
	before := map[string]int{"osv": hits["osv"], "edb": hits["edb"], "msrc": hits["msrc"]}

	// Just imported: a refresh now (for example after a restart) does nothing.
	svc.Refresh(ctx, time.Now().Add(time.Hour), 20*time.Hour)
	for k, v := range before {
		if hits[k] != v {
			t.Fatalf("%s downloaded again right after an import", k)
		}
	}
	// A day later everything imported before is fetched again.
	svc.Refresh(ctx, time.Now().Add(30*time.Hour), 20*time.Hour)
	for k, v := range before {
		if hits[k] <= v {
			t.Fatalf("%s was not refreshed", k)
		}
	}
}
