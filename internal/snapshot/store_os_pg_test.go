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

// TestPGOSProvider checks migration 00310: an "os" provider can be stored,
// only one may exist, and its snapshot refs round-trip.
func TestPGOSProvider(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("snaptest_os_%d", time.Now().UnixNano())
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
	if _, err := pool.Exec(ctx, `CREATE TABLE servers (id BIGSERIAL PRIMARY KEY); INSERT INTO servers DEFAULT VALUES;`); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"00300_snapshots.sql", "00310_os_snapshots.sql"} {
		b, err := Migrations.ReadFile("migrations/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, strings.SplitN(string(b), "-- +goose Down", 2)[0]); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}

	s := NewPG(pool)
	p, err := s.CreateProvider(ctx, ProviderConfig{Name: "os-level", Kind: KindOS, Settings: []byte(`{"lvm_snapshot_percent":15}`), RetentionHours: 72}, nil, nil)
	if err != nil || p.Kind != KindOS || p.HasSecret {
		t.Fatalf("create os provider: %v %+v", err, p)
	}
	if _, err := s.CreateProvider(ctx, ProviderConfig{Name: "os-2", Kind: KindOS}, nil, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second os provider: %v", err)
	}
	ref := &SnapshotRef{Kind: KindOS, VM: VMRef{Kind: KindOS, ID: "1"}, ID: "rhel/pw-1", Name: "pw-1",
		Extra: map[string]string{"method": "lvm", "boot_tar": "/var/lib/patchwright/ossnap/pw-1-boot.tar", "full_rollback": "true"}}
	rec, err := s.CreateSnapshot(ctx, Record{ServerID: 1, ProviderID: p.ID, Label: "deploy", Status: StatusReady, Ref: ref})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSnapshot(ctx, rec.ID)
	if err != nil || got.Ref == nil || got.Ref.Extra["method"] != "lvm" || got.Ref.Extra["boot_tar"] == "" {
		t.Fatalf("%+v %v", got, err)
	}
	// Retention applies to OS-level snapshots like any other provider's.
	exp, err := s.ListExpiredSnapshots(ctx, time.Now().Add(73*time.Hour))
	if err != nil || len(exp) != 1 || exp[0].ID != rec.ID {
		t.Fatalf("expired %v %v", exp, err)
	}
}
