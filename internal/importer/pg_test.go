package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// testEnv is a throwaway schema with the core, snapshot and importer
// migrations applied.
type testEnv struct {
	core *store.PG
	snap *snapshot.PG
	svc  *Service
}

func setupDB(t *testing.T) testEnv {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("importtest_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	core, err := store.Open(ctx, url+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(core.Close)
	if err := core.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.RunGooseMigrations(ctx, core.Pool(), snapshot.Migrations, "migrations", "goose_snapshot_version"); err != nil {
		t.Fatal(err)
	}
	if err := store.RunGooseMigrations(ctx, core.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	kw, err := vault.NewLocalKeyWrapper(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot.NewPG(core.Pool())
	svc := &Service{Store: NewPG(core.Pool()), Core: core, Snapshots: snap, Sealer: vault.New(kw)}
	return testEnv{core: core, snap: snap, svc: svc}
}

// fakeSource returns whatever the test puts in cands.
type fakeSource struct{ cands []Candidate }

func (f *fakeSource) Enumerate(context.Context) ([]Candidate, error) { return f.cands, nil }

func keys(items []Item, status Status) []string {
	var out []string
	for _, it := range items {
		if status == "" || it.Status == status {
			out = append(out, it.Key)
		}
	}
	return out
}

func TestApplyIdempotentDB(t *testing.T) {
	e := setupDB(t)
	ctx := context.Background()
	prov, err := e.snap.CreateProvider(ctx, snapshot.ProviderConfig{Name: "aws", Kind: snapshot.KindAWS, Settings: []byte(`{"region":"us-east-1"}`)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	src := &fakeSource{cands: FinishCandidates("aws", []Candidate{
		{SourceID: "i-1", Name: "web01", Address: "10.0.0.1", OSFamily: "linux", Transports: []string{"ssh"}, Groups: []string{"Web"},
			Target: &SnapshotTarget{ProviderID: prov.ID, VMID: "i-1", Region: "us-east-1"}},
		{SourceID: "i-2", Name: "win01", Address: "10.0.0.2", OSFamily: "windows", Transports: []string{"winrm"}},
	})}
	e.svc.Build = func(context.Context, SourceConfig, Env) (Source, error) { return src, nil }

	// An existing hand-made server with the same address as i-2: it must be
	// adopted (linked), not duplicated.
	existing, err := e.core.CreateServer(ctx, model.Server{Name: "WIN01-manual", Address: "10.0.0.2", Transports: []string{"ssh"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := e.svc.Store.CreateSource(ctx, SourceConfig{Name: "aws-prod", Kind: "aws", ProviderID: &prov.ID,
		Defaults: ApplyOptions{Tags: []string{"imported"}, CreateGroups: true, SnapshotTargets: true}})
	if err != nil {
		t.Fatal(err)
	}

	prev, err := e.svc.PreviewSource(ctx, cfg.ID, "alice", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if prev.Summary.New != 1 || prev.Summary.Update != 0 || prev.Summary.Unchanged != 1 {
		t.Fatalf("preview summary %+v items %+v", prev.Summary, prev.Items)
	}

	run, err := e.svc.Apply(ctx, ApplyRequest{SourceID: &cfg.ID, RunID: prev.ID, Keys: keys(prev.Items, ""), Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	// i-1 created; i-2 matched by address, gets the "imported" option tag.
	if run.Summary.Created != 1 || run.Summary.Updated != 1 {
		t.Fatalf("apply 1 summary %+v items %+v", run.Summary, run.Items)
	}
	srvs, _ := e.core.ListServers(ctx, store.ServerFilter{})
	if len(srvs) != 2 {
		t.Fatalf("servers: %+v", srvs)
	}
	var web model.Server
	for _, s := range srvs {
		if s.Name == "web01" {
			web = s
		}
	}
	if len(web.GroupIDs) != 1 || strings.Join(web.Transports, ",") != "ssh" || !containsFold(web.Tags, "imported") {
		t.Errorf("web01: %+v", web)
	}
	if tg, err := e.snap.GetTarget(ctx, web.ID); err != nil || tg.VMID != "i-1" || tg.ProviderID != prov.ID {
		t.Errorf("snapshot target: %+v %v", tg, err)
	}
	win, _ := e.core.GetServer(ctx, existing.ID)
	if win.Name != "WIN01-manual" || strings.Join(win.Transports, ",") != "ssh" {
		t.Errorf("adopted server must keep its name and transports: %+v", win)
	}

	// Second apply: nothing changes.
	run2, err := e.svc.Apply(ctx, ApplyRequest{SourceID: &cfg.ID, Keys: []string{"i-1", "i-2"}, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if run2.Summary.Created != 0 || run2.Summary.Updated != 0 || run2.Summary.Linked != 2 {
		t.Fatalf("apply 2 summary %+v items %+v", run2.Summary, run2.Items)
	}
	srvs, _ = e.core.ListServers(ctx, store.ServerFilter{})
	if len(srvs) != 2 {
		t.Fatalf("re-apply created servers: %d", len(srvs))
	}

	// The VM is re-IP'd and i-2 disappears: preview follows the link and
	// reports i-2 as missing without deleting it.
	src.cands = FinishCandidates("aws", []Candidate{{SourceID: "i-1", Name: "web01", Address: "10.0.0.11"}})
	prev3, err := e.svc.PreviewSource(ctx, cfg.ID, "alice", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if prev3.Summary.Update != 1 || prev3.Summary.Missing != 1 || prev3.Missing[0].ServerID != existing.ID {
		t.Fatalf("preview 3 %+v %+v", prev3.Summary, prev3.Missing)
	}
	if _, err := e.core.GetServer(ctx, existing.ID); err != nil {
		t.Fatal("missing server was deleted")
	}

	// Audit trail.
	entries, _, err := e.core.ListAudit(ctx, store.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, a := range entries {
		actions[a.Action]++
	}
	if actions["import.apply"] != 2 || actions["server.create"] != 1 || actions["group.create"] != 1 {
		t.Errorf("audit actions %v", actions)
	}

	// Runs list and last run.
	runs, err := e.svc.Store.ListRuns(ctx, &cfg.ID, 10)
	if err != nil || len(runs) != 4 {
		t.Fatalf("runs %d %v", len(runs), err)
	}
	got, _ := e.svc.Store.GetSource(ctx, cfg.ID)
	if got.LastRunID == nil || *got.LastRunID != runs[0].ID {
		t.Errorf("last_run_id %v want %d", got.LastRunID, runs[0].ID)
	}
}

func TestSchedulerAutoAddDB(t *testing.T) {
	e := setupDB(t)
	ctx := context.Background()
	src := &fakeSource{cands: FinishCandidates("ad", []Candidate{{SourceID: "g1", Name: "a", Address: "a.corp"}})}
	e.svc.Build = func(context.Context, SourceConfig, Env) (Source, error) { return src, nil }
	cfg, err := e.svc.Store.CreateSource(ctx, SourceConfig{Name: "ad", Kind: "ad", IntervalMinutes: 60, AutoAdd: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := e.svc.RunDue(ctx); n != 1 {
		t.Fatalf("ran %d", n)
	}
	if n := e.svc.RunDue(ctx); n != 0 { // next_run_at moved an hour ahead
		t.Fatalf("ran again: %d", n)
	}
	srvs, _ := e.core.ListServers(ctx, store.ServerFilter{})
	if len(srvs) != 1 || srvs[0].Name != "a" {
		t.Fatalf("servers %+v", srvs)
	}
	got, _ := e.svc.Store.GetSource(ctx, cfg.ID)
	if got.NextRunAt == nil || time.Until(*got.NextRunAt) < 50*time.Minute {
		t.Errorf("next_run_at %v", got.NextRunAt)
	}
}

func TestCSVOverHTTPDB(t *testing.T) {
	e := setupDB(t)
	ctx := context.Background()
	ct, wk, _ := vault.SealSecret(ctx, e.svc.Sealer, model.Secret{Password: "x"})
	if _, err := e.core.CreateCredential(ctx, model.Credential{Name: "linux-admin", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword, Username: "root"}, ct, wk); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.svc.Routes(mux)
	admin := auth.Principal{Username: "alice", Roles: []model.Role{model.RoleAdmin}}
	do := func(req *http.Request) *httptest.ResponseRecorder {
		req = req.WithContext(auth.WithPrincipal(req.Context(), admin))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := do(httptest.NewRequest("GET", "/api/v1/import/csv/template", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "name,address") {
		t.Fatalf("template %d", rec.Code)
	}

	csvData := "name,address,os_family,credential,groups,tags\r\nweb01,10.0.0.1,linux,linux-admin,web,csv\r\nbad,,,nobody,,\r\n"
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "servers.csv")
	fw.Write([]byte(csvData))
	mw.Close()
	req := httptest.NewRequest("POST", "/api/v1/import/csv/preview", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec = do(req)
	if rec.Code != 200 {
		t.Fatalf("preview %d %s", rec.Code, rec.Body)
	}
	var prev Run
	json.Unmarshal(rec.Body.Bytes(), &prev)
	if prev.Summary.New != 1 || prev.Summary.Invalid != 1 {
		t.Fatalf("preview %+v", prev.Summary)
	}

	apply := func() Run {
		b, _ := json.Marshal(map[string]any{"run_id": prev.ID, "candidates": []string{"web01", "bad"}, "options": map[string]any{"create_groups": true}})
		rec := do(httptest.NewRequest("POST", "/api/v1/import/csv/apply", bytes.NewReader(b)))
		if rec.Code != 200 {
			t.Fatalf("apply %d %s", rec.Code, rec.Body)
		}
		var r Run
		json.Unmarshal(rec.Body.Bytes(), &r)
		return r
	}
	r1 := apply()
	if r1.Summary.Created != 1 || r1.Summary.Skipped != 1 {
		t.Fatalf("apply 1 %+v", r1.Summary)
	}
	r2 := apply() // same preview applied twice: idempotent
	if r2.Summary.Created != 0 || r2.Summary.Updated != 0 {
		t.Fatalf("apply 2 %+v %+v", r2.Summary, r2.Items)
	}
	srvs, _ := e.core.ListServers(ctx, store.ServerFilter{})
	if len(srvs) != 1 || srvs[0].CredentialID == nil || len(srvs[0].GroupIDs) != 1 {
		t.Fatalf("servers %+v", srvs)
	}

	// Raw text/csv body works too; non-admins are refused.
	req = httptest.NewRequest("POST", "/api/v1/import/csv/preview", strings.NewReader("name\nx\n"))
	req.Header.Set("Content-Type", "text/csv")
	if rec := do(req); rec.Code != 200 {
		t.Fatalf("raw preview %d %s", rec.Code, rec.Body)
	}
	req = httptest.NewRequest("GET", "/api/v1/import-runs", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Username: "v", Roles: []model.Role{model.RoleOperator}}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator got %d", rec.Code)
	}

	// Source CRUD validation: AD without a bind credential is a 400.
	rec = do(httptest.NewRequest("POST", "/api/v1/import-sources", strings.NewReader(`{"name":"x","kind":"ad","settings":{}}`)))
	if rec.Code != 400 {
		t.Fatalf("create invalid source %d %s", rec.Code, rec.Body)
	}
	rec = do(httptest.NewRequest("POST", "/api/v1/import-sources", strings.NewReader(`{"name":"x","kind":"nope"}`)))
	if rec.Code != 400 {
		t.Fatalf("unknown kind %d", rec.Code)
	}
	_, err := e.svc.Store.GetSource(ctx, 12345)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}
}
