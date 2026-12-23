package directscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/cveindex"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestWindowsDirectScan(t *testing.T) {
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
	srvRow, err := pg.CreateServer(ctx, model.Server{Name: "ds-test-win", Address: "10.0.0.9", Port: 5986, Transports: []string{"winrm"}})
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteServer(ctx, srvRow.ID)

	hits := 0
	cab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write([]byte("CABDATA")) }))
	defer cab.Close()
	updates, _ := os.ReadFile("../osdriver/testdata/windows-2022-updates.out")
	ft := fake.New(transport.WinRM).On("-File", fake.Response{Stdout: string(updates)}).On("Remove-Item", fake.Response{})

	cves := cveindex.NewStore(pg.Pool())
	if err := store.RunGooseMigrations(ctx, pg.Pool(), cveindex.Migrations, "migrations", cveindex.MigrationsTable); err != nil {
		t.Fatal(err)
	}
	if err := cves.SaveMSRCMonth(ctx, "test", []cveindex.KBCVE{{KB: "KB5035857", CVE: "CVE-2024-1111", CVSS: 8.8, Exploited: true}}); err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Store: &Store{DB: pg.Pool()}, CVEs: cves, CabDir: t.TempDir(), CabURL: cab.URL}
	srv := model.Server{ID: srvRow.ID, Name: "ds-test-win", OSFamily: "windows"}
	var out strings.Builder
	res, err := sc.Run(ctx, ft, srv, 0, &out)
	if err != nil || res.Source != "windows_offline" || len(res.Updates) != 4 {
		t.Fatalf("%v %+v\n%s", err, res, out.String())
	}
	var withCVE int
	for _, u := range res.Updates {
		if len(u.CVEs) == 1 && u.CVEs[0].CVE == "CVE-2024-1111" {
			withCVE++
		}
	}
	if withCVE != 1 {
		t.Fatalf("CVEs not attached to the KB's update: %+v", res.Updates)
	}
	if string(ft.Files[osdriver.WindowsScanCabPath]) != "CABDATA" {
		t.Fatal("cab not copied to the server")
	}
	got, err := sc.Store.Get(ctx, srv.ID)
	if err != nil || len(got.Updates) != 4 || time.Since(got.ScannedAt) > time.Minute {
		t.Fatalf("stored: %v %+v", err, got)
	}
	// Second run reuses the cached package.
	if _, err := sc.Run(ctx, ft, srv, 0, &out); err != nil || hits != 1 {
		t.Fatalf("cab downloaded %d times: %v", hits, err)
	}
	if _, err := sc.Store.Get(ctx, 999999); err != store.ErrNotFound {
		t.Fatalf("missing result: %v", err)
	}
}
