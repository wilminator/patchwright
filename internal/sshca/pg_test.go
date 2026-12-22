package sshca

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// TestPGLifecycle runs the whole rotation on real Postgres with the real
// vault: the schema, the unique "one signing key" rule, and the loss of the
// private half when a key retires.
func TestPGLifecycle(t *testing.T) {
	ctx := context.Background()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	schema := fmt.Sprintf("sshcatest_%d", time.Now().UnixNano())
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
	mk := make([]byte, vault.MasterKeySize)
	rand.Read(mk)
	kw, _ := vault.NewLocalKeyWrapper(mk)

	clock := time.Now()
	pg := NewPG(core.Pool())
	s := &Service{Store: pg, Sealer: vault.New(kw), Audit: core.Audit, Now: func() time.Time { return clock }}

	if err := s.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	// Two replicas starting together must end with one signing key.
	if err := s.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := s.Status(ctx)
	if len(st.Keys) != 1 || st.Keys[0].State != StateActive || !st.Settings.AutoRotate || st.Settings.RotateDays != 90 {
		t.Fatalf("fresh CA: %+v", st)
	}
	cred := model.Credential{Name: "c", Username: "svc"}
	first, err := s.Issue(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "mike", TriggerManual, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "mike", TriggerManual, false); err == nil {
		t.Fatal("two staged rotations at once")
	}
	clock = clock.Add(8 * 24 * time.Hour)
	if err := s.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	second, _ := s.Issue(ctx, cred)
	if second.CAKey == first.CAKey {
		t.Fatal("still signing with the old key")
	}
	clock = clock.Add(8 * 24 * time.Hour)
	if err := s.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Status(ctx)
	states := map[string]int{}
	for _, k := range st.Keys {
		states[k.State]++
	}
	if states[StateActive] != 1 || states[StateRetired] != 1 || len(st.Keys) != 2 {
		t.Fatalf("after two overlaps: %+v", states)
	}
	var n int
	core.Pool().QueryRow(ctx, `SELECT count(*) FROM ssh_ca_keys WHERE state = 'retired' AND (ciphertext IS NOT NULL OR wrapped_key IS NOT NULL)`).Scan(&n)
	if n != 0 {
		t.Fatal("a retired key kept its private half")
	}
	// Emergency rotation.
	if _, err := s.Rotate(ctx, "mike", TriggerManual, true); err != nil {
		t.Fatal(err)
	}
	third, _ := s.Issue(ctx, cred)
	if third.CAKey == second.CAKey {
		t.Fatal("emergency rotation kept the old signing key")
	}
	tk, _ := s.TrustedKeys(ctx)
	if strings.Count(tk, "ssh-ed25519") != 1 {
		t.Fatalf("trusted after emergency:\n%s", tk)
	}
	// Settings persist and validate.
	if err := s.PutSettings(ctx, "mike", Settings{AutoRotate: false, RotateDays: 30, OverlapDays: 3, CertMinutes: 15, SourceAddress: "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := pg.Settings(ctx); got.RotateDays != 30 || got.AutoRotate {
		t.Fatalf("settings: %+v", got)
	}
	audits, _, _ := core.ListAudit(ctx, store.AuditFilter{})
	found := 0
	for _, a := range audits {
		if strings.HasPrefix(a.Action, "sshca.") {
			found++
		}
	}
	if found < 5 {
		t.Fatalf("only %d sshca audit entries", found)
	}
}
