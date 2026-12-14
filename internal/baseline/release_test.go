package baseline

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

func TestValidateReleasePin(t *testing.T) {
	ok := []Entry{{Name: "@release", Version: "2023.6.20241010"}, {Name: "curl", Version: "8.5"}}
	if err := ValidateEntries(KindStandard, ok); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		k  Kind
		es []Entry
	}{
		{KindMinimum, []Entry{{Name: "@release", Version: "2023.6.20241010"}}},
		{KindDeny, []Entry{{Name: "@release", Version: "2023.6.20241010"}}},
		{KindStandard, []Entry{{Name: "@release", Version: "9.4"}}},
		{KindStandard, []Entry{{Name: "@release", Version: "2023.6.20241010", Arch: "x86_64"}}},
		{KindStandard, []Entry{{Name: "@release", Version: "2023.6.20241010"}, {Name: "@RELEASE", Version: "2023.7.20241111"}}},
	} {
		if ValidateEntries(c.k, c.es) == nil {
			t.Errorf("%s %v should be refused", c.k, c.es)
		}
	}
}

func TestReleaseDecision(t *testing.T) {
	al := model.Server{OSID: "amzn", OSVersion: "2023", ReleaseTarget: "2023.7.20250101"}
	pinned := func(v string) []Applied { return []Applied{{Source: Source{Name: "al", Rev: 1, Release: v}}} }
	pin, move, d := releaseDecision(pinned("2023.6.20241010"), al)
	if !move || pin != "2023.6.20241010" || d.Action != ActionInstall {
		t.Errorf("a reachable pin moves: %v %v %+v", pin, move, d)
	}
	if _, move, d = releaseDecision(pinned("2023.9.20250601"), al); move || d.Action != ActionBlocked || !strings.Contains(d.Reason, "newer") {
		t.Errorf("a pin beyond the newest release is blocked: %+v", d)
	}
	al.ReleaseTarget = ""
	if _, move, d = releaseDecision(pinned("2023.6.20241010"), al); move || d.Action != ActionOK {
		t.Errorf("no newer release: nothing to move: %+v", d)
	}
	if _, move, d = releaseDecision(pinned("2023.6.20241010"), model.Server{OSID: "ubuntu", OSVersion: "24.04"}); move || d.Notice == "" {
		t.Errorf("other OS: %+v", d)
	}
	al27 := model.Server{OSID: "amzn", OSVersion: "2027", ReleaseTarget: "2027.1.20270301"}
	if pin, move, _ = releaseDecision(pinned("2027.0.20261204"), al27); !move || pin != "2027.0.20261204" {
		t.Errorf("Amazon Linux 2027 moves to a reachable pin: %v %v", pin, move)
	}
	if _, move, d = releaseDecision(pinned("2023.6.20241010"), al27); move || d.Action != ActionBlocked {
		t.Errorf("a 2023 pin must not move a 2027 server: %+v", d)
	}
	two := append(pinned("2023.6.20241010"), Applied{Source: Source{Name: "b", Rev: 1, Release: "2023.7.20250101"}})
	if _, _, d = releaseDecision(two, model.Server{OSID: "amzn", OSVersion: "2023", ReleaseTarget: "2023.8.20250301"}); d.Action != ActionBlocked {
		t.Errorf("two different pins: %+v", d)
	}
	if _, _, d = releaseDecision(nil, al); d != nil {
		t.Error("no pin, no decision")
	}
}

func TestPGPrepareMovesToPinnedRelease(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("blr_%d", time.Now().UnixNano())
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
	for _, q := range []string{"CREATE TABLE servers (id bigserial PRIMARY KEY)", "CREATE TABLE groups (id bigserial PRIMARY KEY)", "INSERT INTO servers DEFAULT VALUES"} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunGooseMigrations(ctx, pool, Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	st := NewStore(pool)
	srv := model.Server{ID: 1, OSFamily: "linux", OSID: "amzn", OSVersion: "2023", ReleaseTarget: "2023.7.20250101"}
	svc := &Service{Store: st, Enqueue: func(_ context.Context, j model.Job) (model.Job, error) { return j, nil }, Servers: fakeServers{srv: map[int64]model.Server{1: srv}, pk: map[int64][]model.Package{1: {{Name: "curl", Version: "8.5"}}}}}
	b, err := st.CreateBaseline(ctx, Baseline{Name: "al2023", Kind: KindStandard}, []Entry{{Name: "@release", Version: "2023.6.20241010"}, {Name: "curl", Version: "8.7"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	one := int64(1)
	if _, err := st.PutAssignment(ctx, Assignment{BaselineID: b.ID, ServerID: &one}); err != nil {
		t.Fatal(err)
	}
	p, note, nothing, err := svc.Prepare(ctx, 0, 1, model.InstallParams{}, true, nil)
	if err != nil || nothing || p.Release != "2023.6.20241010" || len(p.Packages) != 0 || !strings.Contains(note, "moving to release") {
		t.Fatalf("%+v %q %v %v", p, note, nothing, err)
	}
	eff, _ := svc.Effective(ctx, 1)
	if len(eff.Decisions) == 0 || eff.Decisions[0].Name != "release" || eff.Decisions[0].Action != ActionInstall {
		t.Errorf("effective view: %+v", eff.Decisions)
	}
	// A hold makes the move unsafe, so the server fails before anything changes.
	if _, err := st.CreateHold(ctx, Hold{ServerID: &one, Name: "kernel"}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.Prepare(ctx, 0, 1, model.InstallParams{}, true, nil); err == nil || !strings.Contains(err.Error(), "holds") {
		t.Errorf("a hold must block the move: %v", err)
	}
	// The pin is never staged and never reaches package evaluation.
	if res, err := svc.Stage(ctx, b.ID, nil, "t"); err != nil || len(res.Skipped) != 1 {
		t.Errorf("stage: %+v %v", res, err)
	}
}
