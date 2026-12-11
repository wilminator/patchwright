package winupdate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/server"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/winupdate"
	"github.com/wilminator/patchwright/internal/winupdate/mucatalog"
)

// testDB migrates a private schema (core + every package) and returns the
// core store. Skips without PATCHWRIGHT_TEST_DATABASE_URL.
func testDB(t *testing.T) *store.PG {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("pw_winupdate_it_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	st, err := store.Open(ctx, url+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := server.Migrate(ctx, st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSettingsAndResolution(t *testing.T) {
	st := testDB(t)
	ctx := context.Background()
	wu := &winupdate.Store{DB: st.Pool()}
	svc := &winupdate.Service{Store: wu}

	srv, err := st.CreateServer(ctx, model.Server{Name: "win1", Address: "10.0.0.1", Transports: []string{"winrm"}})
	if err != nil {
		t.Fatal(err)
	}
	ga, _ := st.CreateGroup(ctx, model.Group{Name: "a-sql", ServerIDs: []int64{srv.ID}})
	gb, _ := st.CreateGroup(ctx, model.Group{Name: "b-web", ServerIDs: []int64{srv.ID}})

	check := func(want model.UpdateSource) {
		t.Helper()
		got, why, err := svc.EffectiveSource(ctx, srv)
		if err != nil || got != want {
			t.Fatalf("effective = %s (%s), %v; want %s", got, why, err, want)
		}
	}
	check(model.UpdateSourceDevice) // nothing set anywhere

	if err := wu.SetGroupSource(ctx, ga.ID, model.UpdateSourceMicrosoftUpdate); err != nil {
		t.Fatal(err)
	}
	check(model.UpdateSourceMicrosoftUpdate)

	if err := wu.SetGroupSource(ctx, gb.ID, model.UpdateSourceDevice); err != nil {
		t.Fatal(err)
	}
	check(model.UpdateSourceDevice) // groups disagree

	if err := wu.SetServerSource(ctx, srv.ID, model.UpdateSourceWindowsUpdate); err != nil {
		t.Fatal(err)
	}
	check(model.UpdateSourceWindowsUpdate) // server wins

	// Detected configuration survives a later settings change, and vice versa.
	det := osdriver.WindowsUpdateSource{WSUSServer: "http://wsus:8530", UseWSUS: true, NoInternet: true}
	if err := svc.RecordDetected(ctx, srv.ID, det); err != nil {
		t.Fatal(err)
	}
	set, err := wu.GetServer(ctx, srv.ID)
	if err != nil || set.Source != model.UpdateSourceWindowsUpdate || set.Detected == nil || *set.Detected != det || set.DetectedAt == nil {
		t.Fatalf("server setting: %+v %v", set, err)
	}

	groups, err := wu.ListGroups(ctx)
	if err != nil || len(groups) != 2 || groups[0].Source != model.UpdateSourceMicrosoftUpdate {
		t.Fatalf("groups: %+v %v", groups, err)
	}
	if err := wu.SetServerSource(ctx, 999999, model.UpdateSourceDevice); err != store.ErrNotFound {
		t.Errorf("unknown server: %v", err)
	}
	if _, err := wu.GetGroup(ctx, 999999); err != store.ErrNotFound {
		t.Errorf("unknown group: %v", err)
	}
	// Deleting the server removes its settings row (cascade).
	if err := st.DeleteServer(ctx, srv.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = st.Pool().QueryRow(ctx, "SELECT count(*) FROM windows_update_server_settings").Scan(&n)
	if n != 0 {
		t.Errorf("%d settings rows left after delete", n)
	}
}

// fakeCatalog serves a catalog with one update whose file is content.
func fakeCatalog(t *testing.T, content []byte) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	sum := sha256.Sum256(content)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /DownloadDialog.aspx", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "downloadInformation[0].updateID ='75db73be-799c-4157-98f0-0590399fd20f';\n"+
			"downloadInformation[0].enTitle ='2026-12 Cumulative Update for Windows Server 2022 for x64-based Systems (KB5099999)';\n"+
			"downloadInformation[0].files[0].url = '%s/f/windows10.0-kb5099999-x64_abc.msu';\n"+
			"downloadInformation[0].files[0].fileName = 'windows10.0-kb5099999-x64_abc.msu';\n"+
			"downloadInformation[0].files[0].sha256 = '%s';\n",
			srv.URL, base64.StdEncoding.EncodeToString(sum[:]))
	})
	mux.HandleFunc("GET /f/windows10.0-kb5099999-x64_abc.msu", func(w http.ResponseWriter, r *http.Request) { w.Write(content) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestCatalogImportCreatesArtifact(t *testing.T) {
	st := testDB(t)
	ctx := context.Background()
	content := bytes.Repeat([]byte("MSU!"), 50000)
	cat := fakeCatalog(t, content)
	artStore := artifacts.NewStore(st.Pool())
	storage := &artifacts.LocalDir{Dir: t.TempDir()}
	im := &winupdate.Importer{
		Store:     &winupdate.Store{DB: st.Pool()},
		Catalog:   &mucatalog.Client{BaseURL: cat.URL, AllowHost: func(string) bool { return true }},
		Artifacts: artStore, Storage: storage,
	}
	api := &winupdate.API{Store: im.Store, Importer: im, ServerLookup: st.GetServer}
	mux := http.NewServeMux()
	api.Routes(mux)
	as := func(role model.Role) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Username: "alice", Roles: []model.Role{role}})))
		})
	}
	do := func(role model.Role, method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		as(role).ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	// The file list carries a suggested artifact.
	rec := do(model.RoleOperator, "GET", "/api/v1/microsoft-catalog/updates/75db73be-799c-4157-98f0-0590399fd20f", "")
	var fv winupdate.FilesView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &fv) != nil || len(fv.Files) != 1 {
		t.Fatalf("files: %d %s", rec.Code, rec.Body)
	}
	if s := fv.Files[0].Suggested; s.Name != "KB5099999-x64" || s.Version != "2026.12" || !strings.Contains(s.InstallCommand, "dism.exe") {
		t.Errorf("suggested: %+v", s)
	}

	// Operators may not import (it creates an artifact).
	body := `{"update_id":"75db73be-799c-4157-98f0-0590399fd20f"}`
	if rec := do(model.RoleOperator, "POST", "/api/v1/microsoft-catalog/imports", body); rec.Code != 403 {
		t.Errorf("operator import: %d", rec.Code)
	}
	rec = do(model.RoleAdmin, "POST", "/api/v1/microsoft-catalog/imports", body)
	if rec.Code != 202 {
		t.Fatalf("import: %d %s", rec.Code, rec.Body)
	}
	var imp winupdate.Import
	_ = json.Unmarshal(rec.Body.Bytes(), &imp)
	im.Wait()

	got, err := im.Get(ctx, imp.ID)
	if err != nil || got.Status != "succeeded" || got.ArtifactID == nil || got.BytesDone != int64(len(content)) {
		t.Fatalf("import: %+v %v", got, err)
	}
	art, key, err := artStore.Get(ctx, *got.ArtifactID)
	sum := sha256.Sum256(content)
	if err != nil || art.Name != "KB5099999-x64" || art.Version != "2026.12" || art.OSFamily != "windows" ||
		art.SHA256 != fmt.Sprintf("%x", sum) || art.Size != int64(len(content)) || art.UploadedBy != "alice" ||
		art.FileName != "windows10.0-kb5099999-x64_abc.msu" {
		t.Fatalf("artifact: %+v %v", art, err)
	}
	f, err := storage.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := io.ReadAll(f)
	f.Close()
	if !bytes.Equal(stored, content) {
		t.Error("stored bytes differ from the download")
	}

	// Same name+version again is a conflict, before any download.
	if rec := do(model.RoleAdmin, "POST", "/api/v1/microsoft-catalog/imports", body); rec.Code != 409 {
		t.Errorf("duplicate import: %d %s", rec.Code, rec.Body)
	}
	// A different version is fine; a bad name is a 400.
	if rec := do(model.RoleAdmin, "POST", "/api/v1/microsoft-catalog/imports",
		`{"update_id":"75db73be-799c-4157-98f0-0590399fd20f","name":"bad name!"}`); rec.Code != 400 {
		t.Errorf("bad name: %d %s", rec.Code, rec.Body)
	}
	if rec := do(model.RoleViewer, "GET", "/api/v1/microsoft-catalog/imports", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"succeeded"`) {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestCatalogImportHashMismatchLeavesNothing(t *testing.T) {
	st := testDB(t)
	ctx := context.Background()
	cat := fakeCatalog(t, []byte("published"))
	// The catalog page lists the real hash, but downloads go to a server
	// that answers with different bytes.
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tampered"))
	}))
	t.Cleanup(evil.Close)
	storageDir := t.TempDir()
	im := &winupdate.Importer{
		Store: &winupdate.Store{DB: st.Pool()},
		// The dialog lists cat's URL; rewrite downloads to the tampering server.
		Catalog: &mucatalog.Client{BaseURL: cat.URL, AllowHost: func(string) bool { return true },
			DownloadHTTP: &http.Client{Transport: rewriteTo(evil.URL)}},
		Artifacts: artifacts.NewStore(st.Pool()), Storage: &artifacts.LocalDir{Dir: storageDir},
	}
	imp, err := im.Start(ctx, winupdate.ImportRequest{UpdateID: "75db73be-799c-4157-98f0-0590399fd20f"}, "bob")
	if err != nil {
		t.Fatal(err)
	}
	im.Wait()
	got, _ := im.Get(ctx, imp.ID)
	if got.Status != "failed" || !strings.Contains(got.Error, "does not match") || got.ArtifactID != nil {
		t.Fatalf("import: %+v", got)
	}
	entries, _ := os.ReadDir(storageDir)
	for _, e := range entries {
		if !e.IsDir() {
			t.Errorf("file left in storage: %s", e.Name())
		}
	}
}

type rewriteTo string

func (base rewriteTo) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	u := *r.URL
	nu, _ := http.NewRequest(r.Method, string(base)+u.Path, nil)
	r2.URL = nu.URL
	r2.Host = nu.URL.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func TestServerAPIRBACAndWarning(t *testing.T) {
	st := testDB(t)
	ctx := context.Background()
	wu := &winupdate.Store{DB: st.Pool()}
	srv, _ := st.CreateServer(ctx, model.Server{Name: "win2", Address: "10.0.0.2", Transports: []string{"winrm"}})
	g, _ := st.CreateGroup(ctx, model.Group{Name: "ops", ServerIDs: []int64{srv.ID}})
	_ = wu.RecordDetected(ctx, srv.ID, osdriver.WindowsUpdateSource{UseWSUS: true, WSUSServer: "http://w", NoInternet: true})
	api := &winupdate.API{Store: wu, Importer: &winupdate.Importer{Store: wu}, ServerLookup: st.GetServer}
	mux := http.NewServeMux()
	api.Routes(mux)
	call := func(p auth.Principal, method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(auth.WithPrincipal(ctx, p)))
		return rec
	}
	path := fmt.Sprintf("/api/v1/servers/%d/windows-update", srv.ID)
	groupOp := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{g.ID: model.RoleOperator}}
	groupAdmin := auth.Principal{Username: "ga", GroupRoles: map[int64]model.Role{g.ID: model.RoleAdmin}}
	stranger := auth.Principal{Username: "x", GroupRoles: map[int64]model.Role{g.ID + 100: model.RoleAdmin}}

	if rec := call(stranger, "GET", path, ""); rec.Code != 404 {
		t.Errorf("stranger GET: %d", rec.Code)
	}
	if rec := call(groupOp, "PUT", path, `{"source":"microsoft_update"}`); rec.Code != 403 {
		t.Errorf("operator PUT: %d", rec.Code)
	}
	if rec := call(groupAdmin, "PUT", path, `{"source":"wsus"}`); rec.Code != 400 {
		t.Errorf("bad value: %d", rec.Code)
	}
	rec := call(groupAdmin, "PUT", path, `{"source":"microsoft_update"}`)
	var v winupdate.ServerView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &v) != nil {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	if v.Effective != model.UpdateSourceMicrosoftUpdate || v.Warning == "" || v.Detected == nil || len(v.Groups) != 1 {
		t.Errorf("view: %+v", v)
	}
	// Group settings: global admin only.
	gpath := fmt.Sprintf("/api/v1/groups/%d/windows-update", g.ID)
	if rec := call(groupAdmin, "PUT", gpath, `{"source":"device"}`); rec.Code != 403 {
		t.Errorf("group admin PUT group: %d", rec.Code)
	}
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}
	if rec := call(admin, "PUT", gpath, `{"source":"windows_update"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), "windows_update") {
		t.Errorf("admin PUT group: %d %s", rec.Code, rec.Body)
	}
	if rec := call(groupOp, "GET", "/api/v1/windows-update/groups", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ops"`) {
		t.Errorf("list groups: %d %s", rec.Code, rec.Body)
	}
	if rec := call(stranger, "GET", gpath, ""); rec.Code != 404 {
		t.Errorf("stranger group GET: %d", rec.Code)
	}
}
