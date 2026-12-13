package baseline

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/store"
)

func TestReleaseScope(t *testing.T) {
	b := Baseline{OSRelease: "ubuntu 24.04, rhel 9*, *Server 2019*"}
	cases := []struct {
		srv  model.Server
		want bool
	}{
		{model.Server{OSID: "ubuntu", OSVersion: "24.04"}, true},
		{model.Server{OSID: "ubuntu", OSVersion: "22.04"}, false},
		{model.Server{OSID: "rhel", OSVersion: "9.4"}, true},
		{model.Server{OSID: "rhel", OSVersion: "8.10"}, false},
		{model.Server{OSFamily: "windows", OSID: "windows", OSVersion: "10.0.17763", OSName: "Windows Server 2019 Datacenter"}, true},
		{model.Server{OSFamily: "windows", OSName: "Windows Server 2022 Standard"}, false},
		{model.Server{}, true}, // never scanned: covered
	}
	for i, c := range cases {
		if got := b.AppliesTo(c.srv); got != c.want {
			t.Errorf("case %d (%+v): got %v", i, c.srv, got)
		}
	}
	if !(Baseline{}).AppliesTo(model.Server{OSID: "debian", OSVersion: "12"}) {
		t.Error("no scope means any release")
	}
	if (Baseline{OSFamily: "linux"}).AppliesTo(model.Server{OSFamily: "windows"}) {
		t.Error("family still scopes")
	}
	if ValidateOSRelease("ubuntu [") == nil {
		t.Error("a broken pattern must be refused")
	}
}

func TestPGNativeLocks(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("bln_%d", time.Now().UnixNano())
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
		"INSERT INTO servers DEFAULT VALUES", "INSERT INTO servers DEFAULT VALUES",
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunGooseMigrations(ctx, pool, Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	st := NewStore(pool)
	var queued []model.Job
	svc := &Service{Store: st, Enqueue: func(_ context.Context, j model.Job) (model.Job, error) { queued = append(queued, j); return j, nil },
		Servers: fakeServers{
			srv: map[int64]model.Server{
				1: {ID: 1, OSFamily: "linux", OSID: "ubuntu", OSVersion: "24.04"},
				2: {ID: 2, OSFamily: "linux", OSID: "ubuntu", OSVersion: "22.04"},
			},
			pk: map[int64][]model.Package{
				1: {{Name: "nginx", Version: "1.24.0-2", Arch: "amd64"}, {Name: "curl", Version: "8.5.0", Arch: "amd64"}},
				2: {{Name: "nginx", Version: "1.24.0-2", Arch: "amd64"}},
			},
		}}
	deny, err := st.CreateBaseline(ctx, Baseline{Name: "no-old", Kind: KindDeny, OSRelease: "ubuntu 24.04", NativeEnforce: true},
		[]Entry{{Name: "curl", Version: "8.5.*"}, {Name: "openssl", Version: ">=3.0,<3.1"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	quiet, _ := st.CreateBaseline(ctx, Baseline{Name: "quiet", Kind: KindDeny}, []Entry{{Name: "bash", Version: "5.*"}}, "")
	for _, b := range []Baseline{deny, quiet} {
		for _, id := range []int64{1, 2} {
			if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, ServerID: &id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	one := int64(1)
	if _, err := st.CreateHold(ctx, Hold{ServerID: &one, Name: "nginx", VersionGlob: "1.24.*", Native: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateHold(ctx, Hold{ServerID: &one, Name: "curl", Native: false}); err != nil {
		t.Fatal(err)
	}

	plan, err := svc.PlanNative(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Set) != 2 || len(plan.Unsupported) != 1 || len(plan.Clear) != 0 {
		t.Fatalf("plan for server 1: %+v", plan)
	}
	if p2, _ := svc.PlanNative(ctx, 2); len(p2.Set) != 0 {
		t.Errorf("a baseline scoped to 24.04 must not reach a 22.04 server: %+v", p2)
	}
	q, err := svc.SyncNative(ctx, []int64{1, 2, 1}, "test")
	if err != nil || len(q) != 1 || len(queued) != 1 || queued[0].Kind != model.JobLock {
		t.Fatalf("queued %v %v %v", q, queued, err)
	}
	if err := svc.Applied(ctx, 1, plan.Set, nil); err != nil {
		t.Fatal(err)
	}
	if again, _ := svc.PlanNative(ctx, 1); len(again.Set) != 0 || len(again.Clear) != 0 {
		t.Errorf("after applying, nothing is left to change: %+v", again)
	}
	if q, _ := svc.SyncNative(ctx, []int64{1}, "test"); len(q) != 0 {
		t.Error("an up-to-date server gets no job")
	}
	// Turning enforcement off clears what Patchwright set for the baseline.
	if _, err := st.SetScope(ctx, deny.ID, "ubuntu 24.04", false); err != nil {
		t.Fatal(err)
	}
	off, _ := svc.PlanNative(ctx, 1)
	if len(off.Clear) != 1 || off.Clear[0] != (osdriver.LockItem{Kind: osdriver.LockDeny, Name: "curl", Version: "8.5.*"}) {
		t.Errorf("clear after switching off: %+v", off)
	}
	if err := svc.Applied(ctx, 1, nil, off.Clear); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.ListNativeLocks(ctx, 1); len(l) != 1 || l[0].Kind != osdriver.LockHold {
		t.Errorf("recorded locks: %+v", l)
	}
}
