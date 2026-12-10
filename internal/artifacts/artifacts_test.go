package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

func TestSafeFileName(t *testing.T) {
	cases := map[string]string{
		`C:\Users\me\setup 1.0.msi`: "setup_1.0.msi",
		"../../etc/passwd":          "passwd",
		"pkg_1.2-3_amd64.deb":       "pkg_1.2-3_amd64.deb",
		"":                          "artifact.bin",
		"..":                        "artifact.bin",
		"a;rm -rf $(x).sh":          "a_rm_-rf_x_.sh",
	}
	for in, want := range cases {
		if got := SafeFileName(in); got != want {
			t.Errorf("SafeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGroupByName(t *testing.T) {
	g := GroupByName([]model.Artifact{{Name: "b", Version: "1.0"}, {Name: "a", Version: "1.2.9"},
		{Name: "a", Version: "1.2.10"}, {Name: "a", Version: "1.3.0-rc1"}})
	if len(g) != 2 || g[0].Name != "a" || g[0].Latest != "1.3.0-rc1" || g[0].Versions[1].Version != "1.2.10" {
		t.Fatalf("%+v", g)
	}
}

func TestInstallCommandQuoting(t *testing.T) {
	lin := InstallCommand(model.Artifact{OSFamily: "linux", InstallCommand: "dpkg -i {file}"}, "/tmp/patchwright/x/it's.deb")
	if !lin.Sudo || !strings.Contains(lin.Script, `dpkg -i '/tmp/patchwright/x/it'\''s.deb'`) {
		t.Errorf("linux: %+v", lin)
	}
	win := InstallCommand(model.Artifact{OSFamily: "windows", InstallCommand: "msiexec /i {file} /qn | Out-Null"}, `C:\P\it's.msi`)
	if win.Shell != transport.PowerShell || !strings.Contains(win.Script, `msiexec /i 'C:\P\it''s.msi' /qn`) {
		t.Errorf("windows: %s", win.Script)
	}
}

func TestLocalDir(t *testing.T) {
	l := &LocalDir{Dir: t.TempDir()}
	ctx := context.Background()
	if _, err := l.Save(ctx, "../evil", strings.NewReader("x")); err == nil {
		t.Fatal("path-like key accepted")
	}
	k := NewKey()
	if n, err := l.Save(ctx, k, strings.NewReader("hello")); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	f, err := l.Open(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "hello" {
		t.Fatalf("got %q", b)
	}
	if err := l.Delete(ctx, k); err != nil {
		t.Fatal(err)
	}
	if err := l.Delete(ctx, k); err != nil {
		t.Fatal("second delete should be a no-op:", err)
	}
}

// --- DB-backed tests ------------------------------------------------------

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

type env struct {
	api  *API
	mux  *http.ServeMux
	jobs []model.Job
}

func newEnv(t *testing.T) *env {
	s := testStore(t)
	e := &env{mux: http.NewServeMux()}
	e.api = &API{Store: s, Storage: &LocalDir{Dir: t.TempDir()}, MaxUploadBytes: 1024,
		ServerLookup: func(_ context.Context, id int64) (model.Server, error) {
			switch id {
			case 1:
				return model.Server{ID: 1, Name: "lin1", OSFamily: "linux", GroupIDs: []int64{10}}, nil
			case 2:
				return model.Server{ID: 2, Name: "win1", OSFamily: "windows"}, nil
			}
			return model.Server{}, store.ErrNotFound
		},
		Enqueue: func(_ context.Context, j model.Job) (model.Job, error) {
			e.jobs = append(e.jobs, j)
			j.ID = int64(len(e.jobs))
			return j, nil
		},
	}
	e.api.Routes(e.mux)
	return e
}

var admin = auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}

func (e *env) do(p auth.Principal, r *http.Request) *httptest.ResponseRecorder {
	r = r.WithContext(auth.WithPrincipal(r.Context(), p))
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func uploadReq(fields map[string]string, file []byte) *http.Request {
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, k := range []string{"name", "version", "os_family", "install_command", "notes"} {
		if v, ok := fields[k]; ok {
			_ = mw.WriteField(k, v)
		}
	}
	fw, _ := mw.CreateFormFile("file", "acme agent.deb")
	fw.Write(file)
	mw.Close()
	r := httptest.NewRequest("POST", "/api/v1/artifacts", &b)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

func TestUploadDownloadDedupe(t *testing.T) {
	e := newEnv(t)
	fields := map[string]string{"name": "acme-agent", "version": "1.2.0", "os_family": "linux", "install_command": "dpkg -i {file}"}
	data := []byte("pretend this is a .deb")
	w := e.do(admin, uploadReq(fields, data))
	if w.Code != 201 {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	var art model.Artifact
	_ = json.Unmarshal(w.Body.Bytes(), &art)
	sum := sha256.Sum256(data)
	if art.SHA256 != hex.EncodeToString(sum[:]) || art.Size != int64(len(data)) || art.FileName != "acme_agent.deb" {
		t.Fatalf("metadata %+v", art)
	}
	if w := e.do(admin, uploadReq(fields, data)); w.Code != 409 {
		t.Errorf("duplicate: %d", w.Code)
	}
	if w := e.do(admin, uploadReq(map[string]string{"name": "x", "version": "1", "os_family": "linux", "install_command": "{file}"}, make([]byte, 2000))); w.Code != 413 {
		t.Errorf("too large: %d %s", w.Code, w.Body)
	}
	if w := e.do(admin, uploadReq(map[string]string{"name": "x", "version": "1", "os_family": "linux", "install_command": "no placeholder"}, data)); w.Code != 400 {
		t.Errorf("no {file}: %d", w.Code)
	}
	viewer := auth.Principal{Username: "v", Roles: []model.Role{model.RoleViewer}}
	if w := e.do(viewer, uploadReq(fields, data)); w.Code != 403 {
		t.Errorf("viewer upload: %d", w.Code)
	}
	// Only the one good upload should be on disk (failed ones cleaned up).
	if ents, _ := os.ReadDir(e.api.Storage.(*LocalDir).Dir); len(ents) != 1 {
		t.Errorf("want 1 stored file, got %d", len(ents))
	}

	dl := httptest.NewRequest("GET", "/api/v1/artifacts/"+strconv.FormatInt(art.ID, 10)+"/download", nil)
	if w := e.do(viewer, dl); w.Code != 403 {
		t.Errorf("viewer download: %d", w.Code)
	}
	w = e.do(admin, dl)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) || !strings.Contains(w.Header().Get("Content-Disposition"), "acme_agent.deb") {
		t.Errorf("download: %d %q %v", w.Code, w.Body, w.Header())
	}

	var list struct{ Items []Group }
	_ = json.Unmarshal(e.do(viewer, httptest.NewRequest("GET", "/api/v1/artifacts", nil)).Body.Bytes(), &list)
	if len(list.Items) != 1 || list.Items[0].Latest != "1.2.0" {
		t.Errorf("list: %+v", list)
	}

	// Deploy: OS mismatch rejected; good request enqueues with params.
	body := `{"artifact_id":` + strconv.FormatInt(art.ID, 10) + `}`
	if w := e.do(admin, httptest.NewRequest("POST", "/api/v1/servers/2/deploy-artifact", strings.NewReader(body))); w.Code != 400 {
		t.Errorf("OS mismatch: %d", w.Code)
	}
	op := auth.Principal{Username: "op", GroupRoles: map[int64]model.Role{10: model.RoleOperator}}
	if w := e.do(op, httptest.NewRequest("POST", "/api/v1/servers/1/deploy-artifact", strings.NewReader(body))); w.Code != 202 {
		t.Fatalf("deploy: %d %s", w.Code, w.Body)
	}
	var p DeployParams
	_ = json.Unmarshal(e.jobs[0].Params, &p)
	if e.jobs[0].Kind != model.JobDeployArtifact || p.ArtifactID != art.ID || e.jobs[0].RequestedBy != "op" {
		t.Errorf("job %+v", e.jobs[0])
	}

	if w := e.do(admin, httptest.NewRequest("DELETE", "/api/v1/artifacts/"+strconv.FormatInt(art.ID, 10), nil)); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
	if ents, _ := os.ReadDir(e.api.Storage.(*LocalDir).Dir); len(ents) != 0 {
		t.Errorf("file not deleted")
	}
}

func TestRunDeploy(t *testing.T) {
	e := newEnv(t)
	data := []byte("MSI bytes")
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	w := e.do(admin, uploadReqWin(data))
	if w.Code != 201 {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	var art model.Artifact
	_ = json.Unmarshal(w.Body.Bytes(), &art)
	d := &Deployer{Store: e.api.Store, Storage: e.api.Storage}
	srv := model.Server{ID: 2, Name: "win1", OSFamily: "windows"}
	ctx := context.Background()

	ft := fake.New(transport.WinRM)
	ft.On("New-Item", fake.Response{})
	ft.On("Get-FileHash", fake.Response{Stdout: "===PW-BEGIN===\r\n" + strings.ToUpper(hexSum) + "\r\n===PW-END===\r\n"})
	ft.On("msiexec", fake.Response{ExitCode: 3010, Stdout: "installed"})
	ft.On("Remove-Item", fake.Response{})
	var log bytes.Buffer
	if err := d.RunDeploy(ctx, ft, srv, art, &log); err != nil {
		t.Fatalf("deploy: %v\n%s", err, log.String())
	}
	_, remote := RemotePath(art)
	if !bytes.Equal(ft.Files[remote], data) {
		t.Errorf("file not copied to %s: %v", remote, ft.Files)
	}
	if last := ft.Commands[len(ft.Commands)-1]; !strings.Contains(last.Script, "Remove-Item") {
		t.Errorf("staging not cleaned up")
	}
	ds, _ := e.api.Store.ListDeployments(ctx, 2)
	if len(ds) != 1 || ds[0].Version != "5.0" {
		t.Errorf("deployments %+v", ds)
	}

	// Checksum mismatch must stop before installing.
	bad := fake.New(transport.WinRM)
	bad.On("New-Item", fake.Response{})
	bad.On("Get-FileHash", fake.Response{Stdout: "===PW-BEGIN===\n" + strings.Repeat("0", 64) + "\n===PW-END===\n"})
	bad.On("Remove-Item", fake.Response{})
	if err := d.RunDeploy(ctx, bad, srv, art, nil); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want checksum mismatch, got %v", err)
	}
	for _, c := range bad.Commands {
		if strings.Contains(c.Script, "msiexec") {
			t.Error("installer ran despite checksum mismatch")
		}
	}

	// Failing install command.
	fail := fake.New(transport.WinRM)
	fail.On("New-Item", fake.Response{})
	fail.On("Get-FileHash", fake.Response{Stdout: "===PW-BEGIN===\n" + hexSum + "\n===PW-END===\n"})
	fail.On("msiexec", fake.Response{ExitCode: 1603})
	fail.On("Remove-Item", fake.Response{})
	if err := d.RunDeploy(ctx, fail, srv, art, nil); err == nil {
		t.Fatal("exit 1603 should fail")
	}
}

func uploadReqWin(data []byte) *http.Request {
	return uploadReq(map[string]string{"name": "acme", "version": "5.0", "os_family": "windows",
		"install_command": "msiexec /i {file} /qn /norestart | Out-Null"}, data)
}
