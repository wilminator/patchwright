package deploy

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
	"github.com/wilminator/patchwright/internal/model"
)

// newTestPG resets this package's tables in PATCHWRIGHT_TEST_DATABASE_URL
// and applies the migrations with a goose table private to this package,
// so it never interferes with other packages sharing a test database.
func newTestPG(t *testing.T) *PG {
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
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	migrate(t, db, true)
	migrate(t, db, false)
	return NewPG(pool)
}

func migrate(t *testing.T, db *sql.DB, down bool) {
	t.Helper()
	sub, err := fs.Sub(Migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.NewStore(database.DialectPostgres, "goose_deploy_test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider("", db, sub, goose.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	if down {
		_, err = p.DownTo(context.Background(), 0)
	} else {
		_, err = p.Up(context.Background())
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestPGRepo(t *testing.T) {
	g := newTestPG(t)
	ctx := context.Background()

	p, err := g.CreatePlan(ctx, DeploymentPlan{Name: "web", TargetServerIDs: []int64{1, 2}, Reboot: RebootIfRequired,
		RebootWindow: &TimeWindow{Start: "22:00", End: "02:00"}, Install: model.InstallParams{SecurityOnly: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.CreatePlan(ctx, DeploymentPlan{Name: "web"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup name: %v", err)
	}
	p.MaxParallel = 3
	if p, err = g.UpdatePlan(ctx, p); err != nil || p.MaxParallel != 3 || !p.Install.SecurityOnly || p.RebootWindow.Start != "22:00" {
		t.Fatal(p, err)
	}

	// Scripts and versions.
	s, err := g.CreateScript(ctx, ValidationScript{Name: "nginx", Shell: ShellPOSIX, Script: "true", TimeoutSec: 10, CreatedBy: "a"})
	if err != nil || s.Version != 1 {
		t.Fatal(s, err)
	}
	s2, err := g.AddScriptVersion(ctx, ValidationScript{ID: s.ID, Shell: ShellPOSIX, Script: "true # 2"})
	if err != nil || s2.Version != 2 || s2.Name != "nginx" {
		t.Fatal(s2, err)
	}
	if latest, _ := g.GetScript(ctx, s.ID, 0); latest.Version != 2 {
		t.Fatal(latest)
	}
	if vs, _ := g.ListScriptVersions(ctx, s.ID); len(vs) != 2 || vs[0].Version != 2 {
		t.Fatal(vs)
	}
	if err := g.DeleteScript(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := g.GetScript(ctx, s.ID, 0); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if v1, err := g.GetScript(ctx, s.ID, 1); err != nil || v1.Script != "true" {
		t.Fatal("pinned version of deleted script must stay readable", err)
	}

	// Deployments.
	d, err := g.CreateDeployment(ctx, Deployment{PlanID: &p.ID, Plan: p, Status: DeployPending, StartedBy: "alice",
		Waves: [][]int64{{1}, {2}}, Prereqs: map[int64][]int64{2: {1}},
		Servers: []ServerRun{{ServerID: 1, Stage: StagePending}, {ServerID: 2, Stage: StagePending, Wave: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SetDeploymentStatus(ctx, d.ID, DeployRunning, "", DeployPending); err != nil {
		t.Fatal(err)
	}
	if err := g.SetDeploymentStatus(ctx, d.ID, DeployRunning, "", DeployPending); !errors.Is(err, ErrConflict) {
		t.Fatalf("CAS: %v", err)
	}
	job := int64(77)
	if err := g.SaveServerRun(ctx, d.ID, ServerRun{ServerID: 2, Stage: StageInstall, InstallJobID: &job, Wave: 1, SnapshotNote: "no snapshot"}); err != nil {
		t.Fatal(err)
	}
	got, err := g.GetDeployment(ctx, d.ID)
	if err != nil || got.Status != DeployRunning || got.StartedAt == nil || got.Servers[1].InstallJobID == nil || got.Servers[1].SnapshotNote != "no snapshot" ||
		*got.Servers[1].InstallJobID != 77 || got.Prereqs[2][0] != 1 || got.Plan.Name != "web" {
		t.Fatalf("%+v %v", got, err)
	}
	if act, _ := g.ListActiveDeployments(ctx); len(act) != 1 {
		t.Fatal(act)
	}

	// Schedules.
	next := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	sc, err := g.CreateSchedule(ctx, Schedule{PlanID: p.ID, Name: "n", Cron: "0 2 * * *", Enabled: true, NextRunAt: &next,
		MaintenanceWindow: &TimeWindow{Weekdays: []time.Weekday{time.Saturday}, Start: "00:00", End: "06:00"}})
	if err != nil || sc.MaintenanceWindow == nil || sc.MaintenanceWindow.Weekdays[0] != time.Saturday {
		t.Fatal(sc, err)
	}
	if _, err := g.CreateSchedule(ctx, Schedule{PlanID: 9999, Name: "x", Cron: "* * * * *"}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := g.MarkScheduleRun(ctx, sc.ID, time.Now(), &d.ID, nil); err != nil {
		t.Fatal(err)
	}
	if sc, _ = g.GetSchedule(ctx, sc.ID); sc.LastDeploymentID == nil || sc.NextRunAt != nil {
		t.Fatal(sc)
	}
	// Deleting a plan cascades to schedules and detaches deployments.
	if err := g.DeletePlan(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := g.GetDeployment(ctx, d.ID); got.PlanID != nil {
		t.Fatal("plan id should be nulled")
	}
	if _, err := g.GetSchedule(ctx, sc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestPGLocker(t *testing.T) {
	g := newTestPG(t)
	ctx := context.Background()
	unlock, ok, err := g.TryLock(ctx, deploymentLockKey(1))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, _ := g.TryLock(ctx, deploymentLockKey(1)); ok {
		t.Fatal("second lock on another connection must fail")
	}
	unlock()
	u2, ok, _ := g.TryLock(ctx, deploymentLockKey(1))
	if !ok {
		t.Fatal("lock not released")
	}
	u2()
}

func TestPGScriptParams(t *testing.T) {
	g := newTestPG(t)
	ctx := context.Background()
	s, err := g.CreateScript(ctx, ValidationScript{Name: "p", Shell: ShellPOSIX, Script: "true", TimeoutSec: 5, CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if m, err := g.GetScriptParams(ctx, "server", 7, s.ID); err != nil || m != nil {
		t.Fatalf("empty: %v %v", m, err)
	}
	if err := g.SetScriptParams(ctx, "server", 7, s.ID, map[string]string{"A": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := g.SetScriptParams(ctx, "server", 7, s.ID, map[string]string{"A": "2", "B": ""}); err != nil {
		t.Fatal(err)
	}
	m, err := g.GetScriptParams(ctx, "server", 7, s.ID)
	if err != nil || m["A"] != "2" || len(m) != 2 {
		t.Fatalf("got %v %v", m, err)
	}
	all, err := g.ListScriptParams(ctx, "server", 7)
	if err != nil || len(all[s.ID]) != 2 {
		t.Fatalf("list %v %v", all, err)
	}
	if g.SetScriptParams(ctx, "group", 7, s.ID, nil) != nil {
		t.Fatal("clear")
	}
	if m, _ := g.GetScriptParams(ctx, "server", 7, s.ID); m == nil {
		t.Fatal("server values removed by group clear")
	}
	if err := g.SetScriptParams(ctx, "server", 7, s.ID, nil); err != nil {
		t.Fatal(err)
	}
	if m, _ := g.GetScriptParams(ctx, "server", 7, s.ID); m != nil {
		t.Fatal("not cleared")
	}
}
