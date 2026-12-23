package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// newTestPG connects to PATCHWRIGHT_TEST_DATABASE_URL, migrates, and wipes
// every table so each test starts from an empty database. Tests in this
// package therefore must not run in parallel with each other.
func newTestPG(t *testing.T) *PG {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	p, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// TRUNCATE does not fire the audit_log row trigger, so it can clear it.
	_, err = p.pool.Exec(ctx, `TRUNCATE servers, server_packages, server_updates, credentials,
		jobs, reboot_dependencies, users, user_roles, groups, group_servers,
		user_group_roles, role_mappings, sessions, audit_log RESTART IDENTITY CASCADE`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustServer(t *testing.T, p *PG, name string) model.Server {
	t.Helper()
	s, err := p.CreateServer(context.Background(), model.Server{Name: name, Address: name + ".example.com",
		Transports: []string{"ssh"}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func TestMigrateIdempotentAndExtraTable(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	// Another package's migrations, with their own version table.
	fsys := fstest.MapFS{
		"m/00100_extra.sql": {Data: []byte("-- +goose Up\nCREATE TABLE IF NOT EXISTS store_test_extra (id int);\n-- +goose Down\nDROP TABLE store_test_extra;\n")},
	}
	if err := RunGooseMigrations(ctx, p.Pool(), fsys, "m", "goose_store_test_version"); err != nil {
		t.Fatal(err)
	}
	if err := RunGooseMigrations(ctx, p.Pool(), fsys, "m", "goose_store_test_version"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM goose_store_test_version WHERE version_id = 100`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("version row count %d err %v", n, err)
	}
}

func TestServers(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()

	cred, err := p.CreateCredential(ctx, model.Credential{Name: "c", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "root"}, []byte{1}, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.CreateServer(ctx, model.Server{Name: "web_1", Address: "10.0.0.1", Port: 22,
		Transports: []string{"ssh", "winrm"}, CredentialID: &cred.ID, Tags: []string{"prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.ID == 0 || len(s.Transports) != 2 || *s.CredentialID != cred.ID || s.GroupIDs == nil || s.RebootReasons == nil {
		t.Fatalf("bad server %+v", s)
	}
	_, err = p.CreateServer(ctx, model.Server{Name: "web_1", Address: "x"})
	wantErr(t, err, ErrConflict)
	db := mustServer(t, p, "db1")

	// Credential in use cannot be deleted.
	err = p.DeleteCredential(ctx, cred.ID)
	wantErr(t, err, ErrConflict)
	if err.Error() != "conflict: a server still uses this credential" {
		t.Errorf("message %q", err)
	}

	s.Address = "10.0.0.2"
	s.Tags = nil
	s, err = p.UpdateServer(ctx, s)
	if err != nil || s.Address != "10.0.0.2" || len(s.Tags) != 0 {
		t.Fatalf("update: %+v %v", s, err)
	}
	_, err = p.UpdateServer(ctx, model.Server{ID: 9999, Name: "zz"})
	wantErr(t, err, ErrNotFound)

	if err := p.SetHostKeyFingerprint(ctx, s.ID, "SHA256:abc", "10.0.0.2"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.SetHostKeyFingerprint(ctx, 9999, "x", ""), ErrNotFound)

	err = p.SaveScanResult(ctx, s.ID, ScanResult{
		OSFamily: "linux", OSID: "ubuntu", OSVersion: "24.04", Driver: "apt",
		Packages:       []model.Package{{Name: "openssl", Version: "3.0", Arch: "amd64", Source: "dpkg"}, {Name: "bash", Version: "5"}},
		Updates:        []model.Update{{Name: "openssl", NewVersion: "3.1", Security: true}, {Name: "vim"}},
		RebootRequired: true, RebootReasons: []string{"kernel"},
		SupportNotice: "old OS: it might work",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.SaveScanResult(ctx, 9999, ScanResult{}), ErrNotFound)
	got, err := p.GetServer(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.HostKeyFingerprint != "SHA256:abc" || got.OSID != "ubuntu" || got.PendingUpdates != 2 ||
		got.SecurityUpdates != 1 || !got.RebootRequired || got.LastScanStatus != "ok" || got.LastScanAt == nil ||
		got.SupportNotice != "old OS: it might work" {
		t.Fatalf("after scan: %+v", got)
	}
	pk, err := p.ListPackages(ctx, s.ID, "")
	if err != nil || len(pk) != 2 || pk[0].Name != "bash" {
		t.Fatalf("packages %+v %v", pk, err)
	}
	pk, _ = p.ListPackages(ctx, s.ID, "SSL")
	if len(pk) != 1 {
		t.Fatalf("package search %+v", pk)
	}
	up, err := p.ListUpdates(ctx, s.ID)
	if err != nil || len(up) != 2 || !up[0].Security {
		t.Fatalf("updates %+v %v", up, err)
	}

	if err := p.SaveScanError(ctx, s.ID, "boom"); err != nil {
		t.Fatal(err)
	}
	got, _ = p.GetServer(ctx, s.ID)
	if got.LastScanStatus != "error" || got.LastScanError != "boom" || got.PendingUpdates != 2 {
		t.Fatalf("after scan error %+v", got)
	}

	// Filters.
	yes, no := true, false
	check := func(f ServerFilter, want int) {
		t.Helper()
		l, err := p.ListServers(ctx, f)
		if err != nil || len(l) != want {
			t.Fatalf("filter %+v: got %d (%v), want %d", f, len(l), err, want)
		}
	}
	check(ServerFilter{}, 2)
	check(ServerFilter{Query: "web_"}, 1)
	check(ServerFilter{Query: "EXAMPLE"}, 1)
	// The search box also matches tags.
	s.Tags = []string{"prod-dc"}
	if _, err := p.UpdateServer(ctx, s); err != nil {
		t.Fatal(err)
	}
	check(ServerFilter{Query: "PROD-d"}, 1)
	check(ServerFilter{Query: "no-such-tag"}, 0)
	// Expressions: AND, OR, NOT, parentheses, fields.
	check(ServerFilter{Query: "prod-dc | no-such-tag"}, 1)
	check(ServerFilter{Query: "prod-dc no-such-tag"}, 0)
	check(ServerFilter{Query: "(prod-dc | zzz) -zzz"}, 1)
	check(ServerFilter{Query: "tag:prod"}, 1)
	check(ServerFilter{Query: "-tag:prod"}, 1)
	if _, err := p.ListServers(ctx, ServerFilter{Query: "(no-such"}); err == nil {
		t.Fatal("a malformed expression must be an error")
	}
	check(ServerFilter{OSFamily: "linux"}, 1)
	check(ServerFilter{RebootRequired: &yes}, 1)
	check(ServerFilter{HasUpdates: &no}, 1)
	check(ServerFilter{GroupIDs: []int64{}}, 0)

	g, err := p.CreateGroup(ctx, model.Group{Name: "g", ServerIDs: []int64{db.ID}})
	if err != nil {
		t.Fatal(err)
	}
	check(ServerFilter{GroupIDs: []int64{g.ID}}, 1)
	got, _ = p.GetServer(ctx, db.ID)
	if len(got.GroupIDs) != 1 || got.GroupIDs[0] != g.ID {
		t.Fatalf("group ids %+v", got.GroupIDs)
	}
	// UpdateServer with nil GroupIDs keeps membership; empty clears it.
	got.GroupIDs = nil
	got, _ = p.UpdateServer(ctx, got)
	if len(got.GroupIDs) != 1 {
		t.Fatalf("nil GroupIDs should keep membership: %+v", got.GroupIDs)
	}
	got.GroupIDs = []int64{}
	got, _ = p.UpdateServer(ctx, got)
	if len(got.GroupIDs) != 0 {
		t.Fatalf("empty GroupIDs should clear membership: %+v", got.GroupIDs)
	}

	testHostKeyRotation(t, p, s.ID)

	if err := p.DeleteServer(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteServer(ctx, s.ID), ErrNotFound)
	_, err = p.GetServer(ctx, s.ID)
	wantErr(t, err, ErrNotFound)
	if pk, _ := p.ListPackages(ctx, s.ID, ""); len(pk) != 0 {
		t.Fatal("packages should cascade")
	}
	if err := p.DeleteCredential(ctx, cred.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCredentials(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	c, err := p.CreateCredential(ctx, model.Credential{Name: "k", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword, Username: "u", Sudo: true, CreatedBy: "admin"},
		[]byte("ct"), []byte("wk"))
	if err != nil || c.ID == 0 || !c.Sudo || c.CreatedBy != "admin" {
		t.Fatalf("%+v %v", c, err)
	}
	_, err = p.CreateCredential(ctx, model.Credential{Name: "k", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey}, []byte("x"), []byte("y"))
	wantErr(t, err, ErrConflict)

	c.Username = "v"
	c, err = p.UpdateCredential(ctx, c)
	if err != nil || c.Username != "v" {
		t.Fatalf("%+v %v", c, err)
	}
	_, err = p.UpdateCredential(ctx, model.Credential{ID: 999, Name: "n", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey})
	wantErr(t, err, ErrNotFound)

	if err := p.UpdateCredentialSecret(ctx, c.ID, []byte("ct2"), []byte("wk2")); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.UpdateCredentialSecret(ctx, 999, nil, nil), ErrNotFound)
	ct, wk, err := p.GetCredentialSecret(ctx, c.ID)
	if err != nil || string(ct) != "ct2" || string(wk) != "wk2" {
		t.Fatalf("secret %q %q %v", ct, wk, err)
	}
	_, _, err = p.GetCredentialSecret(ctx, 999)
	wantErr(t, err, ErrNotFound)

	l, err := p.ListCredentials(ctx)
	if err != nil || len(l) != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	if got, err := p.GetCredential(ctx, c.ID); err != nil || got.Name != "k" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := p.DeleteCredential(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteCredential(ctx, c.ID), ErrNotFound)
	_, err = p.GetCredential(ctx, c.ID)
	wantErr(t, err, ErrNotFound)
}

func TestJobs(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	s := mustServer(t, p, "a")
	s2 := mustServer(t, p, "b")

	_, err := p.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: 999})
	wantErr(t, err, ErrNotFound)

	params, _ := json.Marshal(model.InstallParams{SecurityOnly: true})
	inst, err := p.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: s.ID, Params: params, RequestedBy: "alice"})
	if err != nil || inst.Status != model.JobQueued || inst.RequestedBy != "alice" {
		t.Fatalf("%+v %v", inst, err)
	}
	var ip model.InstallParams
	if err := json.Unmarshal(inst.Params, &ip); err != nil || !ip.SecurityOnly {
		t.Fatalf("params %s %v", inst.Params, err)
	}
	// A second mutating job conflicts; a scan does not.
	_, err = p.CreateJob(ctx, model.Job{Kind: model.JobReboot, ServerID: s.ID})
	wantErr(t, err, ErrConflict)
	scan, err := p.CreateJob(ctx, model.Job{Kind: model.JobScan, ServerID: s.ID})
	if err != nil || scan.Params != nil {
		t.Fatalf("scan %+v %v", scan, err)
	}
	if _, err := p.CreateJob(ctx, model.Job{Kind: model.JobReboot, ServerID: s2.ID}); err != nil {
		t.Fatal(err)
	}

	if err := p.MarkJobRunning(ctx, inst.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.MarkJobRunning(ctx, inst.ID); err != nil {
		t.Fatalf("MarkJobRunning should be idempotent: %v", err)
	}
	wantErr(t, p.MarkJobRunning(ctx, 999), ErrNotFound)
	if err := p.AppendJobOutput(ctx, inst.ID, "line1\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.AppendJobOutput(ctx, inst.ID, "line2\n"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.AppendJobOutput(ctx, 999, "x"), ErrNotFound)
	if err := p.FinishJob(ctx, inst.ID, model.JobSucceeded, []byte(`{"installed":3}`), ""); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.FinishJob(ctx, inst.ID, model.JobFailed, nil, "late"), ErrConflict)
	wantErr(t, p.MarkJobRunning(ctx, inst.ID), ErrConflict)
	wantErr(t, p.FinishJob(ctx, 999, model.JobFailed, nil, ""), ErrNotFound)
	if err := p.FinishJob(ctx, scan.ID, model.JobRunning, nil, ""); err == nil {
		t.Fatal("non-terminal status should fail")
	}
	if err := p.FinishJob(ctx, scan.ID, model.JobIncomplete, nil, "1 did not install"); err != nil {
		t.Fatal(err)
	}

	j, err := p.GetJob(ctx, inst.ID)
	if err != nil || j.Output != "line1\nline2\n" || j.Status != model.JobSucceeded ||
		j.StartedAt == nil || j.FinishedAt == nil || string(j.Result) != `{"installed": 3}` {
		t.Fatalf("%+v result=%s %v", j, j.Result, err)
	}
	_, err = p.GetJob(ctx, 999)
	wantErr(t, err, ErrNotFound)

	// Server is free again.
	if _, err := p.CreateJob(ctx, model.Job{Kind: model.JobReboot, ServerID: s.ID}); err != nil {
		t.Fatal(err)
	}

	// Pagination: 4 jobs total, page size 3.
	page, next, err := p.ListJobs(ctx, JobFilter{Limit: 3})
	if err != nil || len(page) != 3 || next == "" || page[0].ID < page[1].ID || page[0].Output != "" {
		t.Fatalf("page1 %+v %q %v", page, next, err)
	}
	page2, next2, err := p.ListJobs(ctx, JobFilter{Limit: 3, Cursor: next})
	if err != nil || len(page2) != 1 || next2 != "" || page2[0].ID >= page[2].ID {
		t.Fatalf("page2 %+v %q %v", page2, next2, err)
	}
	l, _, _ := p.ListJobs(ctx, JobFilter{ServerID: &s.ID})
	if len(l) != 3 {
		t.Fatalf("by server %d", len(l))
	}
	l, _, _ = p.ListJobs(ctx, JobFilter{Status: model.JobSucceeded})
	if len(l) != 1 {
		t.Fatalf("by status %d", len(l))
	}
	if _, _, err := p.ListJobs(ctx, JobFilter{Cursor: "!!"}); err == nil {
		t.Fatal("bad cursor should fail")
	}
}

func TestCreateJobConcurrent(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	s := mustServer(t, p, "a")
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		ok, confl int
	)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: s.ID})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrConflict):
				confl++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || confl != 9 {
		t.Fatalf("ok=%d conflicts=%d", ok, confl)
	}
}

func TestRebootDependencies(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	a, b, c := mustServer(t, p, "a"), mustServer(t, p, "b"), mustServer(t, p, "c")
	dep := func(x, y model.Server) model.RebootDependency {
		return model.RebootDependency{BeforeServerID: x.ID, AfterServerID: y.ID}
	}
	if err := p.AddRebootDependency(ctx, dep(a, b)); err != nil {
		t.Fatal(err)
	}
	if err := p.AddRebootDependency(ctx, dep(b, c)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.AddRebootDependency(ctx, dep(c, a)), ErrConflict) // cycle
	wantErr(t, p.AddRebootDependency(ctx, dep(b, a)), ErrConflict) // 2-cycle
	wantErr(t, p.AddRebootDependency(ctx, dep(a, a)), ErrConflict) // self
	wantErr(t, p.AddRebootDependency(ctx, dep(a, b)), ErrConflict) // duplicate
	wantErr(t, p.AddRebootDependency(ctx, model.RebootDependency{BeforeServerID: a.ID, AfterServerID: 999}), ErrNotFound)
	if err := p.AddRebootDependency(ctx, dep(a, c)); err != nil { // diamond-ish, still a DAG
		t.Fatal(err)
	}

	all, err := p.ListRebootDependencies(ctx, nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("%+v %v", all, err)
	}
	forB, _ := p.ListRebootDependencies(ctx, &b.ID)
	if len(forB) != 2 {
		t.Fatalf("for b %+v", forB)
	}
	if err := p.DeleteRebootDependency(ctx, dep(b, c)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteRebootDependency(ctx, dep(b, c)), ErrNotFound)
	if err := p.AddRebootDependency(ctx, dep(c, b)); err != nil { // now allowed
		t.Fatal(err)
	}
}

func TestGroupRebootDependencies(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	db1, db2, app, web := mustServer(t, p, "db1"), mustServer(t, p, "db2"), mustServer(t, p, "app"), mustServer(t, p, "web")
	dbs, err := p.CreateGroup(ctx, model.Group{Name: "dbs", ServerIDs: []int64{db1.ID, db2.ID}, HACluster: true, Redundancy: "50%+1"})
	if err != nil {
		t.Fatal(err)
	}
	apps, err := p.CreateGroup(ctx, model.Group{Name: "apps", ServerIDs: []int64{app.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if !dbs.HACluster || dbs.Redundancy != "Majority" || dbs.SettleSeconds != 300 || apps.Redundancy != "N+1" {
		t.Fatalf("ha fields %+v %+v", dbs, apps)
	}
	gg := model.RebootDependency{BeforeGroupID: dbs.ID, AfterGroupID: apps.ID}
	if err := p.AddRebootDependency(ctx, gg); err != nil {
		t.Fatal(err)
	}
	if err := p.AddRebootDependency(ctx, model.RebootDependency{BeforeGroupID: apps.ID, AfterServerID: web.ID}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.AddRebootDependency(ctx, gg), ErrConflict) // duplicate
	// web -> db1 closes dbs -> apps -> web -> db1 (db1 is in dbs).
	wantErr(t, p.AddRebootDependency(ctx, model.RebootDependency{BeforeServerID: web.ID, AfterServerID: db1.ID}), ErrConflict)
	// A member on both ends of its own rule is a cycle.
	wantErr(t, p.AddRebootDependency(ctx, model.RebootDependency{BeforeServerID: app.ID, AfterGroupID: apps.ID}), ErrConflict)
	wantErr(t, p.AddRebootDependency(ctx, model.RebootDependency{BeforeGroupID: 99999, AfterServerID: web.ID}), ErrNotFound)

	forDB1, _ := p.ListRebootDependencies(ctx, &db1.ID) // through its group
	if len(forDB1) != 1 || forDB1[0] != gg {
		t.Fatalf("for db1 %+v", forDB1)
	}
	if err := p.DeleteRebootDependency(ctx, gg); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteRebootDependency(ctx, gg), ErrNotFound)
	all, _ := p.ListRebootDependencies(ctx, nil)
	if len(all) != 1 {
		t.Fatalf("all %+v", all)
	}
	// Deleting a group removes its rules (cascade).
	if err := p.DeleteGroup(ctx, apps.ID); err != nil {
		t.Fatal(err)
	}
	all, _ = p.ListRebootDependencies(ctx, nil)
	if len(all) != 0 {
		t.Fatalf("after group delete %+v", all)
	}
}

func TestGroupDefaultCredential(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	own, _ := p.CreateCredential(ctx, model.Credential{Name: "own", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "root"}, []byte{1}, []byte{2})
	shared, _ := p.CreateCredential(ctx, model.Credential{Name: "shared", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "svc"}, []byte{1}, []byte{2})
	other, _ := p.CreateCredential(ctx, model.Credential{Name: "other", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "x"}, []byte{1}, []byte{2})
	a, b := mustServer(t, p, "a"), mustServer(t, p, "b")
	a.CredentialID = &own.ID
	if _, err := p.UpdateServer(ctx, a); err != nil {
		t.Fatal(err)
	}
	// Two groups set a default; "alpha" wins by name for b.
	zg, err := p.CreateGroup(ctx, model.Group{Name: "zulu", ServerIDs: []int64{a.ID, b.ID}, DefaultCredentialID: &other.ID})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := p.CreateGroup(ctx, model.Group{Name: "alpha", ServerIDs: []int64{b.ID}, DefaultCredentialID: &shared.ID})
	if err != nil {
		t.Fatal(err)
	}
	a, _ = p.GetServer(ctx, a.ID)
	b, _ = p.GetServer(ctx, b.ID)
	if *a.EffectiveCredentialID != own.ID || a.CredentialGroupID != nil {
		t.Fatalf("own credential must win: %+v", a)
	}
	if b.CredentialID != nil || *b.EffectiveCredentialID != shared.ID || *b.CredentialGroupID != ag.ID || *b.ConnCredentialID() != shared.ID {
		t.Fatalf("b inherits from alpha: %+v", b)
	}
	list, _ := p.ListServers(ctx, ServerFilter{})
	for _, s := range list {
		if s.ID == b.ID && *s.EffectiveCredentialID != shared.ID {
			t.Fatalf("list: %+v", s)
		}
	}
	// Clearing the defaults leaves b with nothing.
	zg.DefaultCredentialID = nil
	if _, err := p.UpdateGroup(ctx, zg); err != nil {
		t.Fatal(err)
	}
	ag.DefaultCredentialID = nil
	if _, err := p.UpdateGroup(ctx, ag); err != nil {
		t.Fatal(err)
	}
	b, _ = p.GetServer(ctx, b.ID)
	if b.EffectiveCredentialID != nil {
		t.Fatalf("no default left: %+v", b)
	}
}

func TestUsersSessionsMappings(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	if n, err := p.CountUsers(ctx); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	g, err := p.CreateGroup(ctx, model.Group{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := p.CreateUser(ctx, model.User{Username: "alice", Email: "a@x", Roles: []model.Role{model.RoleAdmin},
		GroupRoles: []model.RoleBinding{{Role: model.RoleOperator, GroupID: &g.ID}}}, "hash1")
	if err != nil || u.Source != "local" || len(u.Roles) != 1 || len(u.GroupRoles) != 1 || *u.GroupRoles[0].GroupID != g.ID {
		t.Fatalf("%+v %v", u, err)
	}
	_, err = p.CreateUser(ctx, model.User{Username: "alice"}, "")
	wantErr(t, err, ErrConflict)
	// Two local users (NULL subject) do not collide on (source, subject).
	bob, err := p.CreateUser(ctx, model.User{Username: "bob"}, "")
	if err != nil || bob.Roles == nil || bob.GroupRoles == nil {
		t.Fatalf("%+v %v", bob, err)
	}
	sso, err := p.CreateUser(ctx, model.User{Username: "carol", Source: "oidc", Subject: "sub-1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.CreateUser(ctx, model.User{Username: "carol2", Source: "oidc", Subject: "sub-1"}, "")
	wantErr(t, err, ErrConflict)

	got, hash, err := p.GetUserByUsername(ctx, "alice")
	if err != nil || hash != "hash1" || got.ID != u.ID || len(got.Roles) != 1 {
		t.Fatalf("%+v %q %v", got, hash, err)
	}
	_, hash, _ = p.GetUserByUsername(ctx, "carol")
	if hash != "" {
		t.Fatalf("sso hash %q", hash)
	}
	_, _, err = p.GetUserByUsername(ctx, "nobody")
	wantErr(t, err, ErrNotFound)
	if got, err := p.GetUserBySubject(ctx, "oidc", "sub-1"); err != nil || got.ID != sso.ID || got.Subject != "sub-1" {
		t.Fatalf("%+v %v", got, err)
	}
	_, err = p.GetUserBySubject(ctx, "oidc", "nope")
	wantErr(t, err, ErrNotFound)

	u.DisplayName, u.Disabled, u.Roles = "Alice", true, []model.Role{model.RoleViewer, model.RoleOperator}
	u, err = p.UpdateUser(ctx, u)
	if err != nil || u.DisplayName != "Alice" || !u.Disabled || len(u.Roles) != 2 || len(u.GroupRoles) != 1 {
		t.Fatalf("%+v %v", u, err)
	}
	_, err = p.UpdateUser(ctx, model.User{ID: 999})
	wantErr(t, err, ErrNotFound)

	if err := p.SetUserGroupRoles(ctx, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.GetUser(ctx, u.ID); len(got.GroupRoles) != 0 {
		t.Fatalf("group roles not cleared %+v", got.GroupRoles)
	}
	bad := int64(999)
	wantErr(t, p.SetUserGroupRoles(ctx, u.ID, []model.RoleBinding{{Role: model.RoleViewer, GroupID: &bad}}), ErrNotFound)
	wantErr(t, p.SetUserGroupRoles(ctx, 999, nil), ErrNotFound)
	if err := p.SetUserGroupRoles(ctx, u.ID, []model.RoleBinding{{Role: model.RoleViewer}}); err == nil {
		t.Fatal("binding without group should fail")
	}

	if err := p.SetPassword(ctx, u.ID, "hash2"); err != nil {
		t.Fatal(err)
	}
	if _, h, _ := p.GetUserByUsername(ctx, "alice"); h != "hash2" {
		t.Fatalf("hash %q", h)
	}
	wantErr(t, p.SetPassword(ctx, 999, "x"), ErrNotFound)
	if err := p.TouchLogin(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.GetUser(ctx, u.ID); got.LastLoginAt == nil {
		t.Fatal("last login not set")
	}
	l, err := p.ListUsers(ctx)
	if err != nil || len(l) != 3 || l[0].Username != "alice" || len(l[0].Roles) != 2 {
		t.Fatalf("%+v %v", l, err)
	}

	// Sessions.
	if err := p.CreateSession(ctx, Session{ID: "h1", UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := p.CreateSession(ctx, Session{ID: "h2", UserID: u.ID, ExpiresAt: time.Now().Add(-time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.CreateSession(ctx, Session{ID: "h3", UserID: 999, ExpiresAt: 1}), ErrNotFound)
	if s, err := p.GetSession(ctx, "h1"); err != nil || s.UserID != u.ID {
		t.Fatalf("%+v %v", s, err)
	}
	_, err = p.GetSession(ctx, "h2")
	wantErr(t, err, ErrNotFound)
	if err := p.DeleteExpiredSessions(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	p.pool.QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&n)
	if n != 1 {
		t.Fatalf("sessions left %d", n)
	}
	if err := p.DeleteSession(ctx, "h1"); err != nil {
		t.Fatal(err)
	}
	_, err = p.GetSession(ctx, "h1")
	wantErr(t, err, ErrNotFound)

	// Role mappings.
	m, err := p.ReplaceRoleMappings(ctx, []model.RoleMapping{
		{Provider: "oidc", ClaimValue: "admins", Role: model.RoleAdmin},
		{Provider: "oidc", ClaimValue: "web-ops", Role: model.RoleOperator, Scope: "group:web"},
	})
	if err != nil || len(m) != 2 || m[0].ID == 0 {
		t.Fatalf("%+v %v", m, err)
	}
	m, _ = p.ReplaceRoleMappings(ctx, []model.RoleMapping{{Provider: "oidc", ClaimValue: "x", Role: model.RoleViewer}})
	if l, err := p.ListRoleMappings(ctx); err != nil || len(l) != 1 || l[0].ClaimValue != "x" {
		t.Fatalf("%+v %v", l, err)
	}

	// Deleting a user cascades its sessions and roles.
	if err := p.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteUser(ctx, u.ID), ErrNotFound)
	_, err = p.GetUser(ctx, u.ID)
	wantErr(t, err, ErrNotFound)
	if n, _ := p.CountUsers(ctx); n != 2 {
		t.Fatalf("count %d", n)
	}
}

func TestGroups(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	a, b := mustServer(t, p, "a"), mustServer(t, p, "b")
	g, err := p.CreateGroup(ctx, model.Group{Name: "web", Description: "d", ServerIDs: []int64{a.ID, b.ID, a.ID}})
	if err != nil || len(g.ServerIDs) != 2 {
		t.Fatalf("%+v %v", g, err)
	}
	_, err = p.CreateGroup(ctx, model.Group{Name: "web"})
	wantErr(t, err, ErrConflict)
	_, err = p.CreateGroup(ctx, model.Group{Name: "x", ServerIDs: []int64{999}})
	wantErr(t, err, ErrNotFound)
	empty, err := p.CreateGroup(ctx, model.Group{Name: "empty"})
	if err != nil || empty.ServerIDs == nil {
		t.Fatalf("%+v %v", empty, err)
	}

	g.Name, g.ServerIDs = "web2", []int64{b.ID}
	g, err = p.UpdateGroup(ctx, g)
	if err != nil || g.Name != "web2" || len(g.ServerIDs) != 1 || g.ServerIDs[0] != b.ID {
		t.Fatalf("%+v %v", g, err)
	}
	_, err = p.UpdateGroup(ctx, model.Group{ID: 999, Name: "q"})
	wantErr(t, err, ErrNotFound)
	l, err := p.ListGroups(ctx)
	if err != nil || len(l) != 2 || l[0].Name != "empty" {
		t.Fatalf("%+v %v", l, err)
	}
	if got, err := p.GetGroup(ctx, g.ID); err != nil || got.Description != "d" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := p.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteGroup(ctx, g.ID), ErrNotFound)
	_, err = p.GetGroup(ctx, g.ID)
	wantErr(t, err, ErrNotFound)
	if s, _ := p.GetServer(ctx, b.ID); len(s.GroupIDs) != 0 {
		t.Fatalf("membership should cascade: %+v", s.GroupIDs)
	}
}

func TestAudit(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		actor := "alice"
		if i%2 == 1 {
			actor = "bob"
		}
		if err := p.Audit(ctx, model.AuditEntry{Actor: actor, Action: "server.create", Target: "server:1",
			Details: json.RawMessage(`{"i":1}`)}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := p.Audit(ctx, model.AuditEntry{At: at, Actor: "sys", Action: "x", Target: "server:2"}); err != nil {
		t.Fatal(err)
	}
	page, next, err := p.ListAudit(ctx, AuditFilter{Limit: 4})
	if err != nil || len(page) != 4 || next == "" || !page[0].At.Equal(at) || page[0].Details != nil {
		t.Fatalf("%+v %q %v", page, next, err)
	}
	page2, next2, err := p.ListAudit(ctx, AuditFilter{Limit: 4, Cursor: next})
	if err != nil || len(page2) != 2 || next2 != "" || string(page2[0].Details) != `{"i": 1}` {
		t.Fatalf("%+v %q %v", page2, next2, err)
	}
	if l, _, _ := p.ListAudit(ctx, AuditFilter{Actor: "bob"}); len(l) != 2 {
		t.Fatalf("bob %d", len(l))
	}
	if l, _, _ := p.ListAudit(ctx, AuditFilter{Target: "server:2"}); len(l) != 1 {
		t.Fatalf("target %d", len(l))
	}
	// Append-only at the database level.
	if _, err := p.pool.Exec(ctx, `UPDATE audit_log SET actor = 'mallory'`); err == nil {
		t.Fatal("audit_log update should be refused")
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("audit_log delete should be refused")
	}
}

func TestCursorRoundTrip(t *testing.T) {
	id, err := decodeCursor(encodeCursor(42))
	if err != nil || id != 42 {
		t.Fatalf("%d %v", id, err)
	}
	if id, err := decodeCursor(""); err != nil || id != 0 {
		t.Fatalf("%d %v", id, err)
	}
	for _, bad := range []string{"!!", encodeCursor(0), "YWJj"} {
		if _, err := decodeCursor(bad); err == nil {
			t.Fatalf("%q should be invalid", bad)
		}
	}
}

// testHostKeyRotation walks a key rotation: mismatch recorded (pin kept),
// recorded once per key/IP, UpdateServer cannot touch the pin, accept is
// compare-and-swap and clears the mismatch.
func testHostKeyRotation(t *testing.T, p *PG, id int64) {
	ctx := context.Background()
	get := func() model.Server {
		t.Helper()
		s, err := p.GetServer(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := get(); s.HostKeyFingerprint != "SHA256:abc" || s.HostKeyIP != "10.0.0.2" || s.HostKeyPresented != "" || s.HostKeyMismatchAt != nil {
		t.Fatalf("after pin: %+v", s)
	}
	isNew, err := p.RecordHostKeyMismatch(ctx, id, "SHA256:new", "10.0.0.9")
	if err != nil || !isNew {
		t.Fatalf("first mismatch: %v %v", isNew, err)
	}
	if isNew, err = p.RecordHostKeyMismatch(ctx, id, "SHA256:new", "10.0.0.9"); err != nil || isNew {
		t.Fatalf("repeat mismatch should not be new: %v %v", isNew, err)
	}
	if isNew, _ = p.RecordHostKeyMismatch(ctx, id, "SHA256:new", "10.0.0.10"); !isNew {
		t.Fatal("same key from another IP should be new")
	}
	_, err = p.RecordHostKeyMismatch(ctx, 9999, "x", "")
	wantErr(t, err, ErrNotFound)
	s := get()
	if s.HostKeyFingerprint != "SHA256:abc" || s.HostKeyPresented != "SHA256:new" || s.HostKeyPresentedIP != "10.0.0.10" || s.HostKeyMismatchAt == nil {
		t.Fatalf("after mismatch: %+v", s)
	}
	// A full update with a stale pin value must not change the pin.
	s.HostKeyFingerprint = ""
	if _, err := p.UpdateServer(ctx, s); err != nil {
		t.Fatal(err)
	}
	if get().HostKeyFingerprint != "SHA256:abc" {
		t.Fatal("UpdateServer changed the pin")
	}
	wantErr(t, p.ReplaceHostKeyFingerprint(ctx, id, "SHA256:stale", "SHA256:new", "10.0.0.10"), ErrConflict)
	wantErr(t, p.ReplaceHostKeyFingerprint(ctx, 9999, "", "x", ""), ErrNotFound)
	if err := p.ReplaceHostKeyFingerprint(ctx, id, "SHA256:abc", "SHA256:new", "10.0.0.10"); err != nil {
		t.Fatal(err)
	}
	if s := get(); s.HostKeyFingerprint != "SHA256:new" || s.HostKeyIP != "10.0.0.10" || s.HostKeyPresented != "" || s.HostKeyPresentedIP != "" || s.HostKeyMismatchAt != nil {
		t.Fatalf("after accept: %+v", s)
	}
}

func TestJobProgressRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestPG(t)
	srv, err := s.CreateServer(ctx, model.Server{Name: "p1", Address: "10.0.0.9"})
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: srv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s.GetJobProgress(ctx, j.ID); err != nil || p != nil {
		t.Fatalf("new job progress = %+v, %v", p, err)
	}
	pct := 40
	want := model.JobProgress{Phase: model.PhaseDownloading, Current: 2, Total: 5, Item: "KB1", Percent: &pct, PhaseSince: time.Now().UTC().Truncate(time.Second), UpdatedAt: time.Now().UTC().Truncate(time.Second)}
	if err := s.SetJobProgress(ctx, j.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetJob(ctx, j.ID)
	if err != nil || got.Progress == nil || got.Progress.Current != 2 || *got.Progress.Percent != 40 || !got.Progress.PhaseSince.Equal(want.PhaseSince) {
		t.Fatalf("GetJob progress = %+v, %v", got.Progress, err)
	}
	list, _, err := s.ListJobs(ctx, JobFilter{ServerID: &srv.ID})
	if err != nil || len(list) != 1 || list[0].Progress == nil || list[0].Progress.Phase != model.PhaseDownloading {
		t.Fatalf("ListJobs progress = %+v, %v", list, err)
	}
}
