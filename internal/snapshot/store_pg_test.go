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

// TestPGStore runs against a real Postgres when
// PATCHWRIGHT_TEST_DATABASE_URL is set (CI provides one). It uses a
// throwaway schema with a stub servers table so it does not depend on the
// core store's migrations.
func TestPGStore(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("snaptest_%d", time.Now().UnixNano())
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

	up, err := Migrations.ReadFile("migrations/00300_snapshots.sql")
	if err != nil {
		t.Fatal(err)
	}
	upSQL := strings.SplitN(string(up), "-- +goose Down", 2)[0]
	if _, err := pool.Exec(ctx, `CREATE TABLE servers (id BIGSERIAL PRIMARY KEY); INSERT INTO servers DEFAULT VALUES; INSERT INTO servers DEFAULT VALUES;`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, upSQL); err != nil {
		t.Fatal(err)
	}

	s := NewPG(pool)
	p, err := s.CreateProvider(ctx, ProviderConfig{Name: "vc", Kind: KindVMware, Settings: []byte(`{"endpoint":"vc"}`), RetentionHours: 1}, []byte("ct"), []byte("wk"))
	if err != nil || !p.HasSecret || p.ID == 0 {
		t.Fatalf("create: %v %+v", err, p)
	}
	if _, err := s.CreateProvider(ctx, ProviderConfig{Name: "vc", Kind: KindVMware}, nil, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("dup name: %v", err)
	}
	p.Name = "vc2"
	if p, err = s.UpdateProvider(ctx, p); err != nil || p.Name != "vc2" {
		t.Fatalf("update: %v", err)
	}
	if err := s.UpdateProviderSecret(ctx, p.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if p, _ = s.GetProvider(ctx, p.ID); p.HasSecret {
		t.Fatal("secret not cleared")
	}

	if _, err := s.GetTarget(ctx, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing target: %v", err)
	}
	tg, err := s.PutTarget(ctx, ServerTarget{ServerID: 1, ProviderID: p.ID, VMID: "vm-1"})
	if err != nil || tg.VMID != "vm-1" {
		t.Fatalf("put target: %v", err)
	}
	if tg, _ = s.PutTarget(ctx, ServerTarget{ServerID: 1, ProviderID: p.ID, VMName: "web"}); tg.VMID != "" || tg.VMName != "web" {
		t.Fatalf("upsert: %+v", tg)
	}

	r, err := s.CreateSnapshot(ctx, Record{ServerID: 1, ProviderID: p.ID, Label: "pre", Status: StatusCreating})
	if err != nil {
		t.Fatal(err)
	}
	r.Status, r.Ref = StatusReady, &SnapshotRef{Kind: KindVMware, ID: "snapshot-9", VM: VMRef{ID: "vm-1"}}
	if err := s.UpdateSnapshot(ctx, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSnapshot(ctx, r.ID)
	if err != nil || got.Ref == nil || got.Ref.ID != "snapshot-9" {
		t.Fatalf("get: %v %+v", err, got)
	}
	if err := s.SetSnapshotStatus(ctx, r.ID, []Status{StatusCreating}, StatusDeleting); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("guarded status: %v", err)
	}
	if err := s.SetSnapshotStatus(ctx, r.ID, []Status{StatusReady}, StatusReverting); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSnapshotStatus(ctx, 999, []Status{StatusReady}, StatusReverting); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	_ = s.SetSnapshotStatus(ctx, r.ID, []Status{StatusReverting}, StatusReady)

	exp, err := s.ListExpiredSnapshots(ctx, time.Now())
	if err != nil || len(exp) != 0 {
		t.Fatalf("expired now: %v %d", err, len(exp))
	}
	if exp, _ = s.ListExpiredSnapshots(ctx, time.Now().Add(2*time.Hour)); len(exp) != 1 {
		t.Fatalf("expired later: %d", len(exp))
	}
	list, _ := s.ListSnapshots(ctx, 1)
	if len(list) != 1 {
		t.Fatalf("list: %d", len(list))
	}

	if err := s.DeleteProvider(ctx, p.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("in-use delete: %v", err)
	}
	r.Status = StatusDeleted
	_ = s.UpdateSnapshot(ctx, r)
	_ = s.DeleteTarget(ctx, 1)
	if err := s.DeleteProvider(ctx, p.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// Server delete keeps the snapshot row with server_id NULL -> 0.
	p2, _ := s.CreateProvider(ctx, ProviderConfig{Name: "aws", Kind: KindAWS}, nil, nil)
	r2, _ := s.CreateSnapshot(ctx, Record{ServerID: 2, ProviderID: p2.ID, Status: StatusReady})
	if _, err := pool.Exec(ctx, `DELETE FROM servers WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSnapshot(ctx, r2.ID); got.ServerID != 0 {
		t.Fatalf("server id after delete: %d", got.ServerID)
	}
}
