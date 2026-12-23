package credrotate

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// pgRig is a Service on a throwaway Postgres schema with the fake DC.
func pgRig(t *testing.T) (*Service, *fakeDC, *store.PG, model.Credential, vault.Sealer) {
	t.Helper()
	ctx := context.Background()
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	schema := fmt.Sprintf("credrotatetest_%d", time.Now().UnixNano())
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
	key := make([]byte, vault.MasterKeySize)
	rand.Read(key)
	kw, _ := vault.NewLocalKeyWrapper(key)
	sealer := vault.New(kw)
	dc := &fakeDC{password: "Old-Password-1", acct: Account{DN: "CN=svc", CannotChangeKnown: true, PwdLastSet: time.Now().Add(-240 * time.Hour), MinAge: 24 * time.Hour}}
	ct, wk, _ := vault.SealSecret(ctx, sealer, model.Secret{Password: dc.password})
	cred, err := core.CreateCredential(ctx, model.Credential{Name: "svc", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsNTLM, Username: `CORP\svc`}, ct, wk)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{
		Store: NewPG(core.Pool()), Sealer: sealer,
		GetCredential: core.GetCredential, GetSecret: core.GetCredentialSecret, Audit: core.Audit,
		Dial: dc.dial, VerifyAttempts: 1, VerifyWait: time.Millisecond,
	}
	return svc, dc, core, cred, sealer
}

func TestPGRotationLifecycle(t *testing.T) {
	ctx := context.Background()
	svc, dc, core, cred, sealer := pgRig(t)

	if _, err := svc.Store.Get(ctx, cred.ID); err == nil {
		t.Fatal("no config yet")
	}
	cfg, err := svc.Store.Put(ctx, Config{CredentialID: cred.ID, AutoRotate: true, IntervalDays: 7, RotateOnSubmit: true, LDAP: gmsa.Conn{URL: "ldaps://dc1.corp.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NextAttemptAt == nil || cfg.Status != StatusNever || cfg.LDAP.URL == "" {
		t.Fatalf("first save should schedule the first run: %+v", cfg)
	}
	// Turning auto-rotate off drops the schedule.
	off, _ := svc.Store.Put(ctx, Config{CredentialID: cred.ID, IntervalDays: 7, RotateOnSubmit: true, LDAP: cfg.LDAP})
	if off.NextAttemptAt != nil {
		t.Fatalf("auto off should clear the schedule: %+v", off)
	}

	o, err := svc.Rotate(ctx, cred.ID, "mike", TriggerManual)
	if err != nil || o.Status != StatusOK {
		t.Fatalf("%+v %v", o, err)
	}
	// The credentials table now holds what AD holds, and nothing is pending.
	ct, wk, _ := core.GetCredentialSecret(ctx, cred.ID)
	sec, err := vault.OpenSecret(ctx, sealer, ct, wk)
	if err != nil || sec.Password != dc.password || sec.Password == "Old-Password-1" {
		t.Fatalf("promoted secret %q vs AD %q (%v)", sec.Password, dc.password, err)
	}
	got, _ := svc.Store.Get(ctx, cred.ID)
	if got.PendingSince != nil || got.LastRotatedAt == nil || got.Status != StatusOK {
		t.Fatalf("%+v", got)
	}
	list, _ := svc.Store.List(ctx)
	if len(list) != 1 {
		t.Fatalf("list = %d", len(list))
	}

	// Claim is exclusive until the outcome is recorded.
	if ok, _ := svc.Store.Claim(ctx, cred.ID, time.Now()); !ok {
		t.Fatal("first claim")
	}
	if ok, _ := svc.Store.Claim(ctx, cred.ID, time.Now()); ok {
		t.Fatal("second claim must fail")
	}

	// Deleting the credential removes its rotation state.
	if err := core.DeleteCredential(ctx, cred.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.Get(ctx, cred.ID); err == nil {
		t.Fatal("rotation row should cascade")
	}
}

func TestPGScheduledRetryAfterPolicyWait(t *testing.T) {
	ctx := context.Background()
	svc, dc, _, cred, _ := pgRig(t)
	svc.Store.Put(ctx, Config{CredentialID: cred.ID, IntervalDays: 30, RotateOnSubmit: true, LDAP: gmsa.Conn{URL: "ldaps://dc1.corp.example.com"}})
	dc.acct.PwdLastSet = time.Now().Add(-time.Hour)
	o, err := svc.Rotate(ctx, cred.ID, "mike", TriggerSubmit)
	if err != nil {
		t.Fatal(err)
	}
	if o.Status != StatusWaiting || o.NextAttemptAt == nil {
		t.Fatalf("%+v", o)
	}
	// Move the clock past the retry time: the scheduler picks it up.
	svc.Now = func() time.Time { return o.NextAttemptAt.Add(time.Minute) }
	dc.acct.PwdLastSet = time.Now().Add(-48 * time.Hour)
	if n := svc.RunDue(ctx); n != 1 {
		t.Fatalf("ran %d", n)
	}
	got, _ := svc.Store.Get(ctx, cred.ID)
	if got.Status != StatusOK {
		t.Fatalf("%+v", got)
	}
}
