package gmsa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// setupSvc gives a Service backed by a throwaway Postgres schema and the
// fake directory.
func setupSvc(t *testing.T) (*Service, *fakeDir, *store.PG) {
	t.Helper()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	schema := fmt.Sprintf("gmsatest_%d", time.Now().UnixNano())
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
	if err := store.RunGooseMigrations(ctx, core.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	f := newFakeDir()
	s := &Service{
		Store: NewPG(core.Pool()),
		Credential: func(_ context.Context, id int64) (string, string, error) {
			return `CORP\svc-patchwright`, "pw", nil
		},
		GetServer: core.GetServer,
		Audit:     core.Audit,
		Dial: func(_ context.Context, c Conn, user, pass string) (Directory, error) {
			if user != `CORP\svc-patchwright` || pass != "pw" {
				return nil, errors.New("bad bind")
			}
			return f, nil
		},
	}
	return s, f, core
}

func status(err error) int {
	var e *api.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func TestServiceLifecycle(t *testing.T) {
	s, f, core := setupSvc(t)
	cred, err := core.CreateCredential(ctx, model.Credential{Name: "ad", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsNTLM, Username: `CORP\svc-patchwright`}, []byte("x"), []byte("y"))
	if err != nil {
		t.Fatal(err)
	}
	web, err := core.CreateServer(ctx, model.Server{Name: "web01", Address: "web01.corp.example.com", Transports: []string{"winrm"}, OSFamily: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	lin, _ := core.CreateServer(ctx, model.Server{Name: "lin1", Address: "lin1.test", Transports: []string{"ssh"}, OSFamily: "linux"})

	if _, err := s.Create(ctx, Account{Name: "bad name!", CredentialID: cred.ID}, "admin"); status(err) != http.StatusBadRequest {
		t.Fatalf("validation: %v", err)
	}
	a, err := s.Create(ctx, Account{Name: "pwagent", CredentialID: cred.ID, LDAP: Conn{URL: "ldaps://dc1"},
		AccountOU: testSrvOU, GroupOU: testGrpOU, State: StateProvisioned, AccountDN: "CN=evil"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if a.State != StatePlanned || a.AccountDN != "" {
		t.Fatalf("client must not set state fields: %+v", a)
	}
	if _, err := s.AddServer(ctx, a.ID, web.ID, "op"); status(err) != http.StatusConflict {
		t.Fatalf("add before provision: %v", err)
	}

	a, err = s.Check(ctx, a.ID)
	if err != nil || a.LastCheck == nil || !a.LastCheck.OK || a.Domain != "CORP" {
		t.Fatalf("check: %v %+v", err, a.LastCheck)
	}
	a, err = s.Provision(ctx, a.ID, "admin")
	if err != nil || a.State != StateProvisioned || a.Principal() != `CORP\pwagent$` {
		t.Fatalf("provision: %v %+v", err, a)
	}
	// Persisted.
	if got, _ := s.Store.GetAccount(ctx, a.ID); got.GroupSID == "" || !got.CreatedGroup || got.ProvisionedAt == nil {
		t.Fatalf("stored %+v", got)
	}

	// Frozen fields once provisioned; description is fine.
	in := a
	in.GroupName = "other"
	if _, err := s.Update(ctx, a.ID, in, "admin"); status(err) != http.StatusConflict {
		t.Fatalf("frozen: %v", err)
	}
	in = a
	in.Description = "agents"
	if u, err := s.Update(ctx, a.ID, in, "admin"); err != nil || u.Description != "agents" || u.GroupDN != a.GroupDN {
		t.Fatalf("update: %v %+v", err, u)
	}
	if err := s.Delete(ctx, a.ID, "admin"); status(err) != http.StatusConflict {
		t.Fatalf("delete provisioned: %v", err)
	}

	// (os_family is only set by a scan, so a fresh server is "unknown";
	// the deploy job rejects non-Windows hosts itself.)
	if _, err := s.AddServer(ctx, a.ID, lin.ID, "op"); err == nil {
		t.Fatal("a host without a computer account must fail")
	}
	f.put("CN=DC1,OU=Domain Controllers,"+testDomain, map[string]string{"objectClass": "computer", "objectCategory": "computer",
		"sAMAccountName": "DC1$", "dNSHostName": "dc1.corp.example.com", "userAccountControl": "532480"})
	dc, _ := core.CreateServer(ctx, model.Server{Name: "dc1", Address: "dc1.corp.example.com", Transports: []string{"winrm"}})
	if _, err := s.AddServer(ctx, a.ID, dc.ID, "op"); status(err) != http.StatusBadRequest || !strings.Contains(err.Error(), "domain controller") {
		t.Fatalf("dc must be refused: %v", err)
	}
	enr, err := s.AddServer(ctx, a.ID, web.ID, "op")
	if err != nil || !enr.Added || enr.Principal != `CORP\pwagent$` || !strings.HasPrefix(enr.ComputerDN, "CN=WEB01,") {
		t.Fatalf("add: %v %+v", err, enr)
	}
	g, _ := f.get(a.GroupDN)
	if len(g.Attrs["member"]) != 1 {
		t.Fatalf("group %+v", g)
	}
	if enr2, err := s.AddServer(ctx, a.ID, web.ID, "op"); err != nil || enr2.Added {
		t.Fatalf("second add: %v %+v", err, enr2)
	}

	if _, err := s.Teardown(ctx, a.ID, false, "admin"); status(err) != http.StatusConflict {
		t.Fatalf("teardown with hosts: %v", err)
	}
	if n, err := s.ReleaseServer(ctx, web.ID, "op"); err != nil || n != 1 {
		t.Fatalf("release: %d %v", n, err)
	}
	g, _ = f.get(a.GroupDN)
	if len(g.Attrs["member"]) != 0 {
		t.Fatalf("still a member: %+v", g)
	}
	if ms, _ := s.Store.ListMembers(ctx, a.ID); len(ms) != 0 {
		t.Fatalf("members %+v", ms)
	}

	// Force teardown with a host still in.
	if _, err := s.AddServer(ctx, a.ID, web.ID, "op"); err != nil {
		t.Fatal(err)
	}
	a, err = s.Teardown(ctx, a.ID, true, "admin")
	if err != nil || a.State != StatePlanned || a.GroupDN != "" {
		t.Fatalf("teardown: %v %+v", err, a)
	}
	if ms, _ := s.Store.ListMembers(ctx, a.ID); len(ms) != 0 {
		t.Fatalf("members after teardown %+v", ms)
	}
	if _, ok := f.get("CN=pwagent," + testSrvOU); ok {
		t.Fatal("gMSA still in AD")
	}
	if err := s.Delete(ctx, a.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := core.ListAudit(ctx, store.AuditFilter{Target: fmt.Sprintf("gmsa:%d", a.ID)})
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	for _, want := range []string{"gmsa.create", "gmsa.provision", "gmsa.add_host", "gmsa.remove_host", "gmsa.teardown", "gmsa.delete"} {
		if !strings.Contains(strings.Join(actions, ","), want) {
			t.Errorf("audit lacks %s: %v", want, actions)
		}
	}
}

func TestServiceProvisionFailureIsRecorded(t *testing.T) {
	s, f, core := setupSvc(t)
	cred, _ := core.CreateCredential(ctx, model.Credential{Name: "ad", AccountType: model.AccountWindowsLocal, WindowsAuth: model.WindowsNTLM, Username: "u"}, []byte("x"), []byte("y"))
	a, err := s.Create(ctx, Account{Name: "pwagent", CredentialID: cred.ID, LDAP: Conn{URL: "ldaps://dc1"}, AccountOU: testSrvOU, GroupOU: testGrpOU}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.failAdd = classGMSA
	if _, err := s.Provision(ctx, a.ID, "admin"); status(err) != http.StatusBadGateway {
		t.Fatalf("got %v", err)
	}
	got, _ := s.Store.GetAccount(ctx, a.ID)
	if got.State != StatePlanned || got.GroupDN != "" {
		t.Fatalf("%+v", got)
	}
	// The credential cannot be deleted while a profile uses it.
	if err := core.DeleteCredential(ctx, cred.ID); err == nil {
		t.Fatal("credential deleted from under a gMSA profile")
	}
}
