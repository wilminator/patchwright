package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wilminator/patchwright/internal/store"
)

// TestPGPolicy runs the policy queries against a real Postgres when
// PATCHWRIGHT_TEST_DATABASE_URL is set (CI provides one), in a throwaway
// schema with stub servers and groups tables.
func TestPGPolicy(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("snappol_%d", time.Now().UnixNano())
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

	if _, err := pool.Exec(ctx, `CREATE TABLE servers (id BIGSERIAL PRIMARY KEY); INSERT INTO servers DEFAULT VALUES;
		CREATE TABLE groups (id BIGSERIAL PRIMARY KEY); INSERT INTO groups DEFAULT VALUES; INSERT INTO groups DEFAULT VALUES;`); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"migrations/00300_snapshots.sql", "migrations/00320_snapshot_policy.sql"} {
		b, err := Migrations.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		up := strings.SplitN(string(b), "-- +goose Down", 2)[0]
		if _, err := pool.Exec(ctx, up); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	s := NewPG(pool)
	prov, err := s.CreateProvider(ctx, ProviderConfig{Name: "vc", Kind: KindVMware, Settings: []byte(`{"endpoint":"vc"}`)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.GetServerPolicy(ctx, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	sp, err := s.PutServerPolicy(ctx, ServerPolicy{ServerID: 1, Policy: Policy{Mode: ModeHypervisor, ProviderID: prov.ID}})
	if err != nil || sp.ProviderID != prov.ID || sp.Mode != ModeHypervisor {
		t.Fatalf("put: %v %+v", err, sp)
	}
	sp, err = s.PutServerPolicy(ctx, ServerPolicy{ServerID: 1, Policy: Policy{Mode: ModeOS, Method: "lvm"}})
	if err != nil || sp.ProviderID != 0 || sp.Method != "lvm" {
		t.Fatalf("update: %v %+v", err, sp)
	}
	if _, err := s.PutGroupPolicy(ctx, GroupPolicy{GroupID: 1, Policy: Policy{Mode: ModeNone}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutGroupPolicy(ctx, GroupPolicy{GroupID: 2, Policy: Policy{Mode: ModeAuto}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutGroupPolicy(ctx, GroupPolicy{GroupID: 99, Policy: Policy{Mode: ModeNone}}); !errors.Is(err, store.ErrNotFound) && err == nil {
		t.Fatalf("unknown group should fail: %v", err)
	}
	gps, err := s.ListGroupPolicies(ctx, []int64{1, 2, 3})
	if err != nil || len(gps) != 2 {
		t.Fatalf("list: %v %+v", err, gps)
	}
	if none, err := s.ListGroupPolicies(ctx, nil); err != nil || len(none) != 0 {
		t.Fatalf("empty: %v %+v", err, none)
	}
	// The provider cannot be deleted while a policy names it... it no longer does here,
	// but a hypervisor policy must block it.
	if _, err := s.PutGroupPolicy(ctx, GroupPolicy{GroupID: 2, Policy: Policy{Mode: ModeHypervisor, ProviderID: prov.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProvider(ctx, prov.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("delete provider in use by a policy: %v", err)
	}
	if err := s.DeleteGroupPolicy(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServerPolicy(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetServerPolicy(ctx, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
