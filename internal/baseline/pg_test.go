package baseline

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

type fakeServers struct {
	srv map[int64]model.Server
	ups map[int64][]model.Update
	pk  map[int64][]model.Package
}

func (f fakeServers) GetServer(_ context.Context, id int64) (model.Server, error) {
	s, ok := f.srv[id]
	if !ok {
		return s, store.ErrNotFound
	}
	return s, nil
}
func (f fakeServers) GetGroup(_ context.Context, id int64) (model.Group, error) {
	return model.Group{ID: id, ServerIDs: []int64{1}}, nil
}
func (f fakeServers) ListUpdates(_ context.Context, id int64) ([]model.Update, error) {
	return f.ups[id], nil
}
func (f fakeServers) ListPackages(_ context.Context, id int64, _ string) ([]model.Package, error) {
	return f.pk[id], nil
}

// TestPGService runs the store and service against a real Postgres when
// PATCHWRIGHT_TEST_DATABASE_URL is set, in a throwaway schema with stub
// servers and groups tables.
func TestPGService(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("bl_%d", time.Now().UnixNano())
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
		"CREATE TABLE servers (id bigserial PRIMARY KEY)",
		"CREATE TABLE groups (id bigserial PRIMARY KEY)",
		"INSERT INTO servers DEFAULT VALUES", "INSERT INTO servers DEFAULT VALUES",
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
	fs := fakeServers{
		srv: map[int64]model.Server{
			1: {ID: 1, OSFamily: "linux", GroupIDs: []int64{1}},
			2: {ID: 2, OSFamily: "windows"},
		},
		ups: map[int64][]model.Update{1: {{Name: "curl", CurrentVersion: "8.5", NewVersion: "8.6", Arch: "amd64"}}},
		pk:  map[int64][]model.Package{1: {{Name: "curl", Version: "8.5", Arch: "amd64"}}},
	}
	svc := &Service{Store: st, Servers: fs}

	b, err := st.CreateBaseline(ctx, Baseline{Name: "web", Kind: KindStandard, OSFamily: "linux"},
		[]Entry{{Name: "curl", Version: "8.5"}}, "alice")
	if err != nil || b.LatestRev != 1 {
		t.Fatalf("create: %+v %v", b, err)
	}
	if _, err := st.CreateBaseline(ctx, Baseline{Name: "web", Kind: KindStandard}, []Entry{{Name: "x", Version: "1"}}, ""); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	rev2, err := st.AddRevision(ctx, b.ID, []Entry{{Name: "curl", Version: "8.6"}}, "bump", "alice", nil)
	if err != nil || rev2.Rev != 2 {
		t.Fatalf("revision: %+v %v", rev2, err)
	}
	if r1, _ := st.GetRevision(ctx, b.ID, 1); r1.Entries[0].Version != "8.5" {
		t.Fatalf("revision 1 changed: %+v", r1)
	}

	// Assigned through a group, following the newest revision.
	gid := int64(1)
	if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, GroupID: &gid}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, GroupID: &gid, PinnedRev: ptr(9)}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pin to a missing revision: %v", err)
	}
	eff, err := svc.Effective(ctx, 1)
	if err != nil || len(eff.Baselines) != 1 || eff.Baselines[0].Rev != 2 {
		t.Fatalf("effective: %+v %v", eff, err)
	}
	// Windows server: not reached.
	if eff2, _ := svc.Effective(ctx, 2); len(eff2.Baselines) != 0 {
		t.Fatalf("server 2 should have none: %+v", eff2)
	}

	pins, err := svc.PinRevisions(ctx, []int64{1, 2})
	if err != nil || pins[1][b.ID] != 2 || len(pins[2]) != 0 {
		t.Fatalf("pins: %v %v", pins, err)
	}
	// Revision 3 appears after the pin: the pinned run still uses 2.
	if _, err := st.AddRevision(ctx, b.ID, []Entry{{Name: "curl", Version: "9.0"}}, "", "", nil); err != nil {
		t.Fatal(err)
	}
	p, note, nothing, err := svc.Prepare(ctx, 5, 1, model.InstallParams{SecurityOnly: true}, true, pins[1])
	if err != nil || nothing || len(p.Packages) != 1 || p.Packages[0] != "curl" || p.SecurityOnly || note == "" {
		t.Fatalf("prepare pinned: %+v %q %v %v", p, note, nothing, err)
	}
	// Following the newest revision (9.0) is not obtainable: blocked.
	if _, _, _, err := svc.Prepare(ctx, 6, 1, model.InstallParams{}, true, nil); err == nil {
		t.Fatal("expected a preflight failure for 9.0")
	}
	runs, err := st.ListRuns(ctx, 5)
	if err != nil || len(runs) != 1 || runs[0].Revisions["web"] != 2 || runs[0].Decisions[0].Action != ActionInstall {
		t.Fatalf("runs: %+v %v", runs, err)
	}

	// A server-level pin beats the group's follow.
	sid := int64(1)
	if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, ServerID: &sid, PinnedRev: ptr(1)}); err != nil {
		t.Fatal(err)
	}
	if eff, _ = svc.Effective(ctx, 1); eff.Baselines[0].Rev != 1 || !eff.Baselines[0].Pinned {
		t.Fatalf("server pin: %+v", eff.Baselines)
	}

	// Holds from a group reach the server, with and without baselines.
	if _, err := st.CreateHold(ctx, Hold{GroupID: &gid, Name: "curl", Reason: "pinned by vendor"}); err != nil {
		t.Fatal(err)
	}
	p, note, nothing, err = svc.Prepare(ctx, 0, 1, model.InstallParams{}, false, nil)
	if err != nil || !nothing || note == "" || len(p.Packages) != 0 {
		t.Fatalf("hold: %+v %q %v %v", p, note, nothing, err)
	}
	if hs, _ := st.ServerHolds(ctx, 1, []int64{1}); len(hs) != 1 {
		t.Fatalf("holds: %v", hs)
	}

	// A minimum above the installed version, and a deny rule for it.
	mn, err := st.CreateBaseline(ctx, Baseline{Name: "floor", Kind: KindMinimum}, []Entry{{Name: "curl", Version: "9.5"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	dn, err := st.CreateBaseline(ctx, Baseline{Name: "no-curl-8.5", Kind: KindDeny}, []Entry{{Name: "curl", Version: "8.5*"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{mn.ID, dn.ID} {
		if _, err := st.PutAssignment(ctx, Assignment{BaselineID: id, GroupID: &gid}); err != nil {
			t.Fatal(err)
		}
	}
	al, err := svc.Alerts(ctx, 0)
	if err != nil || len(al) == 0 {
		t.Fatalf("alerts: %v %v", al, err)
	}
	only, _ := svc.Alerts(ctx, dn.ID)
	for _, a := range only {
		if a.Baseline != "no-curl-8.5 rev 1" && a.Decision.Name != "curl" {
			t.Fatalf("alert for the wrong baseline: %+v", a)
		}
	}
	// Prepare without applying baselines still leaves a denied update out.
	fs.ups[1] = []model.Update{{Name: "curl", CurrentVersion: "8.4", NewVersion: "8.5.1", Arch: "amd64"}, {Name: "bash", CurrentVersion: "1", NewVersion: "2"}}
	if err := st.DeleteHold(ctx, 1); err != nil {
		t.Fatal(err)
	}
	p, _, _, err = svc.Prepare(ctx, 0, 1, model.InstallParams{}, false, nil)
	if err != nil || len(p.Packages) != 1 || p.Packages[0] != "bash" {
		t.Fatalf("deny filter: %+v %v", p, err)
	}

	if err := st.DeleteBaseline(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if as, _ := st.ListAssignments(ctx, b.ID); len(as) != 0 {
		t.Fatalf("assignments survived the delete: %v", as)
	}
}

func ptr[T any](v T) *T { return &v }
