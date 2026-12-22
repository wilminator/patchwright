package sshca

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

type plainSealer struct{}

func (plainSealer) Seal(_ context.Context, p []byte) ([]byte, []byte, error) {
	return append([]byte(nil), p...), []byte("wk"), nil
}
func (plainSealer) Open(_ context.Context, ct, _ []byte) ([]byte, error) {
	return append([]byte(nil), ct...), nil
}

// memStore keeps the CA in memory with the same rules as the SQL schema.
type memStore struct {
	set  Settings
	keys []Key
	ct   map[int64][]byte
	next int64
}

func newMem() *memStore {
	return &memStore{set: Settings{AutoRotate: true, RotateDays: 90, OverlapDays: 7, CertMinutes: 10}, ct: map[int64][]byte{}}
}
func (m *memStore) Settings(context.Context) (Settings, error)      { return m.set, nil }
func (m *memStore) PutSettings(_ context.Context, s Settings) error { m.set = s; return nil }
func (m *memStore) List(context.Context) ([]Key, error)             { return slices.Clone(m.keys), nil }
func (m *memStore) Insert(_ context.Context, k Key, ct, _ []byte) (Key, error) {
	for _, o := range m.keys {
		if (k.State == StateActive || k.State == StatePending) && o.State == k.State {
			return Key{}, store.ErrConflict
		}
	}
	m.next++
	k.ID, k.CreatedAt = m.next, time.Now()
	m.keys = append(m.keys, k)
	m.ct[k.ID] = ct
	return k, nil
}
func (m *memStore) ActiveSecret(context.Context) (Key, []byte, []byte, error) {
	for _, k := range m.keys {
		if k.State == StateActive {
			return k, m.ct[k.ID], nil, nil
		}
	}
	return Key{}, nil, nil, store.ErrNotFound
}
func (m *memStore) Move(_ context.Context, id int64, from, to string, now time.Time, retireAt *time.Time) (bool, error) {
	for i := range m.keys {
		k := &m.keys[i]
		if k.ID != id || k.State != from {
			continue
		}
		k.State = to
		switch to {
		case StateActive:
			k.ActivatedAt = &now
		case StatePrevious:
			k.RetireAt = retireAt
		case StateRetired:
			k.RetiredAt = &now
			delete(m.ct, k.ID)
		}
		return true, nil
	}
	return false, nil
}

func newSvc(clock *time.Time) (*Service, *memStore, *[]string) {
	m := newMem()
	var audits []string
	return &Service{Store: m, Sealer: plainSealer{}, Now: func() time.Time { return *clock },
		Audit: func(_ context.Context, e model.AuditEntry) error { audits = append(audits, e.Action); return nil }}, m, &audits
}

func states(m *memStore) []string {
	var out []string
	for _, k := range m.keys {
		out = append(out, k.State)
	}
	return out
}

func TestIssueSignsAValidShortLivedCertificate(t *testing.T) {
	clock := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s, m, _ := newSvc(&clock)
	m.set.SourceAddress = "10.0.0.5, 10.1.0.0/16"
	iss, err := s.Issue(context.Background(), model.Credential{Name: "linux: prod", Username: `CORP\svc-patch`})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(iss.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert := pub.(*ssh.Certificate)
	ca, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(m.keys[0].PublicKey))
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.Marshal()) }, Clock: func() time.Time { return clock }}
	if err := checker.CheckCert(`svc-patch`, cert); err != nil {
		t.Fatalf("certificate rejected for the short name: %v", err)
	}
	if err := checker.CheckCert(`CORP\svc-patch`, cert); err != nil {
		t.Fatalf("certificate rejected for DOMAIN\\user: %v", err)
	}
	if err := checker.CheckCert(`someone-else`, cert); err == nil {
		t.Fatal("certificate accepted for an unlisted user")
	}
	if cert.CriticalOptions["source-address"] != "10.0.0.5,10.1.0.0/16" {
		t.Fatalf("source-address = %q", cert.CriticalOptions["source-address"])
	}
	clock = clock.Add(11 * time.Minute)
	if err := checker.CheckCert("svc-patch", cert); err == nil {
		t.Fatal("certificate still valid after its lifetime")
	}
	if strings.Contains(cert.KeyId, " ") || !strings.HasPrefix(cert.KeyId, "patchwright:linux__prod:") {
		t.Fatalf("key id = %q", cert.KeyId)
	}
	if !strings.Contains(iss.PrivateKey, "PRIVATE KEY") {
		t.Fatal("no private key")
	}
}

func TestPrincipals(t *testing.T) {
	cases := map[string][]string{
		"root":                 {"root"},
		`CORP\Svc`:             {`CORP\Svc`, "Svc", "svc"},
		"svc@corp.example.com": {"svc@corp.example.com", "svc", `CORP\svc`},
	}
	for in, want := range cases {
		got := Principals(in)
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("Principals(%q) = %v, missing %q", in, got, w)
			}
		}
	}
}

func TestStagedRotation(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, m, audits := newSvc(&clock)
	ctx := context.Background()
	if err := s.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Ensure(ctx); err != nil || len(m.keys) != 1 {
		t.Fatalf("Ensure twice: %v, %d keys", err, len(m.keys))
	}
	first := m.keys[0].Fingerprint

	if _, err := s.Rotate(ctx, "mike", TriggerManual, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, "mike", TriggerManual, false); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second rotation while one runs: %v", err)
	}
	trusted, _ := s.TrustedKeys(ctx)
	if n := strings.Count(trusted, "ssh-ed25519"); n != 2 {
		t.Fatalf("hosts should trust 2 keys during the overlap, got %d:\n%s", n, trusted)
	}
	// Still signing with the old key.
	if iss, _ := s.Issue(ctx, model.Credential{Name: "c", Username: "u"}); iss.CAKey != first {
		t.Fatal("signed with the new key before the overlap ended")
	}

	clock = clock.Add(8 * 24 * time.Hour)
	if err := s.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	if got := states(m); !slices.Equal(got, []string{StatePrevious, StateActive}) {
		t.Fatalf("after overlap: %v", got)
	}
	if iss, _ := s.Issue(ctx, model.Credential{Name: "c", Username: "u"}); iss.CAKey == first {
		t.Fatal("still signing with the old key")
	}

	clock = clock.Add(8 * 24 * time.Hour)
	if err := s.Advance(ctx); err != nil {
		t.Fatal(err)
	}
	if got := states(m); !slices.Equal(got, []string{StateRetired, StateActive}) {
		t.Fatalf("after second overlap: %v", got)
	}
	if _, ok := m.ct[m.keys[0].ID]; ok {
		t.Fatal("a retired key kept its private half")
	}
	trusted, _ = s.TrustedKeys(ctx)
	if strings.Count(trusted, "ssh-ed25519") != 1 {
		t.Fatalf("retired key still published:\n%s", trusted)
	}
	for _, a := range []string{"sshca.create", "sshca.rotate.start", "sshca.activate", "sshca.retire"} {
		if !slices.Contains(*audits, a) {
			t.Errorf("no %s audit entry in %v", a, *audits)
		}
	}
}

func TestAutomaticRotationStartsWhenDue(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, m, _ := newSvc(&clock)
	ctx := context.Background()
	_ = s.Ensure(ctx)
	t0 := clock
	m.keys[0].ActivatedAt = &t0
	clock = clock.Add(89 * 24 * time.Hour)
	_ = s.Advance(ctx)
	if len(m.keys) != 1 {
		t.Fatal("rotated early")
	}
	clock = clock.Add(2 * 24 * time.Hour)
	_ = s.Advance(ctx)
	if got := states(m); !slices.Equal(got, []string{StateActive, StatePending}) {
		t.Fatalf("after 91 days: %v", got)
	}
	m2 := newMem()
	m2.set.AutoRotate = false
	s.Store = m2
	_ = s.Ensure(ctx)
	t1 := clock
	m2.keys[0].ActivatedAt = &t1
	clock = clock.Add(400 * 24 * time.Hour)
	_ = s.Advance(ctx)
	if len(m2.keys) != 1 {
		t.Fatal("rotated with automatic rotation off")
	}
}

func TestEmergencyRotationRetiresTheOldKeyAtOnce(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, m, _ := newSvc(&clock)
	ctx := context.Background()
	_ = s.Ensure(ctx)
	old := m.keys[0].Fingerprint
	if _, err := s.Rotate(ctx, "mike", TriggerManual, true); err != nil {
		t.Fatal(err)
	}
	if got := states(m); !slices.Equal(got, []string{StateRetired, StateActive}) {
		t.Fatalf("states: %v", got)
	}
	trusted, _ := s.TrustedKeys(ctx)
	if strings.Contains(trusted, strings.TrimPrefix(old, "SHA256:")[:4]) && strings.Count(trusted, "ssh-ed25519") != 1 {
		t.Fatalf("old key still trusted:\n%s", trusted)
	}
}

func TestSettingsValidation(t *testing.T) {
	bad := []Settings{{RotateDays: 0, OverlapDays: 1, CertMinutes: 5}, {RotateDays: 1, OverlapDays: 0, CertMinutes: 5}, {RotateDays: 1, OverlapDays: 1, CertMinutes: 0}, {RotateDays: 1, OverlapDays: 1, CertMinutes: 5, SourceAddress: "10.0.0.1, "}}
	for _, b := range bad {
		if b.validate() == nil {
			t.Errorf("%+v accepted", b)
		}
	}
	if err := (Settings{RotateDays: 90, OverlapDays: 7, CertMinutes: 10, SourceAddress: "10.0.0.0/8, 192.168.1.5"}).validate(); err != nil {
		t.Error(err)
	}
}

func TestSetupRefusesUnsafeInput(t *testing.T) {
	clock := time.Now()
	s, _, _ := newSvc(&clock)
	for _, bad := range []string{"a b", "x;rm -rf /", "$(id)", "a'b", "", `a"b`} {
		if bad != "" && ValidAccount(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"svc-patch", `CORP\svc-patch`, "svc@corp.example.com", "domain_users"} {
		if !ValidAccount(good) {
			t.Errorf("%q refused", good)
		}
	}
	if _, err := s.SetupServer(context.Background(), nil, SetupOptions{Account: "a b"}); err == nil {
		t.Error("a bad account reached the transport")
	}
	if _, err := s.SetupServer(context.Background(), nil, SetupOptions{Refresh: true, PublicURL: "ftp://x"}); err == nil {
		t.Error("a bad public URL reached the transport")
	}
}
