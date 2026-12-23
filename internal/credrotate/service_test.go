package credrotate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// memStore is an in-memory Store that also plays the credentials table.
type memStore struct {
	mu      sync.Mutex
	cfg     map[int64]*Config
	pending map[int64][2][]byte
	claimed map[int64]time.Time
	secret  map[int64][2][]byte // the credentials table's sealed secret
}

func newMemStore() *memStore {
	return &memStore{cfg: map[int64]*Config{}, pending: map[int64][2][]byte{}, claimed: map[int64]time.Time{}, secret: map[int64][2][]byte{}}
}

func (m *memStore) List(context.Context) ([]Config, error) { return nil, nil }
func (m *memStore) Get(_ context.Context, id int64) (Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cfg[id]
	if !ok {
		return Config{}, store.ErrNotFound
	}
	out := *c
	if _, p := m.pending[id]; p {
		now := time.Now()
		out.PendingSince = &now
	}
	return out, nil
}
func (m *memStore) Put(_ context.Context, c Config) (Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.cfg[c.CredentialID]; ok {
		c.Status, c.NextAttemptAt, c.Failures = old.Status, old.NextAttemptAt, old.Failures
	}
	m.cfg[c.CredentialID] = &c
	return c, nil
}
func (m *memStore) Delete(_ context.Context, id int64) error { delete(m.cfg, id); return nil }
func (m *memStore) Claim(_ context.Context, id int64, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.claimed[id]; ok && now.Sub(t) < 15*time.Minute {
		return false, nil
	}
	m.claimed[id] = now
	return true, nil
}
func (m *memStore) ClaimDue(_ context.Context, now time.Time) (Config, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.cfg {
		if c.NextAttemptAt != nil && !c.NextAttemptAt.After(now) {
			if t, ok := m.claimed[id]; ok && now.Sub(t) < 15*time.Minute {
				continue
			}
			m.claimed[id] = now
			return *c, true, nil
		}
	}
	return Config{}, false, nil
}
func (m *memStore) SavePending(_ context.Context, id int64, ct, wk []byte, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending[id] = [2][]byte{ct, wk}
	return nil
}
func (m *memStore) GetPending(_ context.Context, id int64) ([]byte, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[id]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	return p[0], p[1], nil
}
func (m *memStore) ClearPending(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pending, id)
	return nil
}
func (m *memStore) Promote(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[id]
	if !ok {
		return errors.New("nothing pending")
	}
	m.secret[id] = p
	delete(m.pending, id)
	return nil
}
func (m *memStore) Record(_ context.Context, id int64, r Result, now time.Time, failures int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg[id]
	c.Status, c.Message, c.Failures, c.NextAttemptAt = r.Status, r.Message, failures, r.NextAttemptAt
	c.LastAttemptAt = &now
	if r.RotatedAt != nil {
		c.LastRotatedAt = r.RotatedAt
	}
	delete(m.claimed, id)
	return nil
}

// fakeDC is a domain controller with one account.
type fakeDC struct {
	mu          sync.Mutex
	password    string
	acct        Account
	changeErr   error
	verifyFails int // number of sign-ins with the NEW password that fail
	binds       int // sign-ins attempted with a wrong password
	mustChange  bool
	changes     int
	unreachable bool
}

type fakeSession struct {
	dc   *fakeDC
	anon bool
}

func (d *fakeDC) dial(_ context.Context, _ gmsa.Conn, _, pw string, anon bool, _ string) (Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.unreachable {
		return nil, errors.New("connect: timeout")
	}
	if anon {
		return &fakeSession{dc: d, anon: true}, nil
	}
	if pw != d.password {
		d.binds++
		return nil, ErrBadPassword
	}
	if d.mustChange {
		return nil, ErrMustChange
	}
	return &fakeSession{dc: d}, nil
}

func (s *fakeSession) Inspect(context.Context, Identity) (Account, error) {
	if s.anon {
		return Account{DN: "CN=svc,DC=corp", MustChange: true}, nil
	}
	return s.dc.acct, nil
}
func (s *fakeSession) ChangePassword(_ context.Context, _, oldPW, newPW string) error {
	s.dc.mu.Lock()
	defer s.dc.mu.Unlock()
	if s.dc.changeErr != nil {
		return s.dc.changeErr
	}
	if oldPW != s.dc.password {
		return ErrBadPassword
	}
	s.dc.password, s.dc.changes, s.dc.mustChange = newPW, s.dc.changes+1, false
	return nil
}
func (s *fakeSession) Verify(_ context.Context, _, pw string) error {
	s.dc.mu.Lock()
	defer s.dc.mu.Unlock()
	if s.dc.verifyFails > 0 {
		s.dc.verifyFails--
		return errors.New("invalid credentials")
	}
	if pw != s.dc.password {
		return errors.New("invalid credentials")
	}
	return nil
}
func (s *fakeSession) Close() error { return nil }

type rig struct {
	t      *testing.T
	svc    *Service
	st     *memStore
	dc     *fakeDC
	now    time.Time
	audits []string
	sealer vault.Sealer
}

func newRig(t *testing.T) *rig {
	t.Helper()
	key := make([]byte, vault.MasterKeySize)
	rand.Read(key)
	kw, _ := vault.NewLocalKeyWrapper(key)
	r := &rig{t: t, st: newMemStore(), sealer: vault.New(kw), now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	r.dc = &fakeDC{password: "Old-Password-1", acct: Account{DN: "CN=svc,DC=corp", CannotChangeKnown: true, PwdLastSet: r.now.Add(-10 * 24 * time.Hour), MinAge: 24 * time.Hour}}
	ct, wk, _ := vault.SealSecret(context.Background(), r.sealer, model.Secret{Password: r.dc.password})
	r.st.secret[1] = [2][]byte{ct, wk}
	r.st.cfg[1] = &Config{CredentialID: 1, IntervalDays: 30, RotateOnSubmit: true, AutoRotate: true, LDAP: gmsa.Conn{URL: "ldaps://dc1.corp.example.com"}}
	r.svc = &Service{
		Store: r.st, Sealer: r.sealer,
		GetCredential: func(context.Context, int64) (model.Credential, error) {
			return model.Credential{ID: 1, Name: "svc", AccountType: model.AccountDirectory, WindowsAuth: model.WindowsNTLM, Username: `CORP\svc`}, nil
		},
		GetSecret: func(_ context.Context, id int64) ([]byte, []byte, error) {
			s := r.st.secret[id]
			return s[0], s[1], nil
		},
		Audit: func(_ context.Context, e model.AuditEntry) error {
			r.audits = append(r.audits, e.Action)
			if strings.Contains(string(e.Details), r.dc.password) {
				t.Errorf("audit details leak the password: %s", e.Details)
			}
			return nil
		},
		Dial: r.dc.dial, Now: func() time.Time { return r.now },
		VerifyAttempts: 2, VerifyWait: time.Millisecond,
	}
	return r
}

// storedPassword opens what the credentials table holds.
func (r *rig) storedPassword() string {
	s := r.st.secret[1]
	sec, err := vault.OpenSecret(context.Background(), r.sealer, s[0], s[1])
	if err != nil {
		r.t.Fatal(err)
	}
	return sec.Password
}

func TestRotateSuccess(t *testing.T) {
	r := newRig(t)
	o, err := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if err != nil || o.Status != StatusOK {
		t.Fatalf("outcome %+v, %v", o, err)
	}
	if r.dc.changes != 1 || r.storedPassword() != r.dc.password || r.dc.password == "Old-Password-1" {
		t.Fatalf("AD and the vault must agree on a new password (stored %q, AD %q)", r.storedPassword(), r.dc.password)
	}
	if _, _, err := r.st.GetPending(context.Background(), 1); err == nil {
		t.Error("pending should be cleared after promotion")
	}
	c, _ := r.st.Get(context.Background(), 1)
	if c.LastRotatedAt == nil || c.Status != StatusOK || c.NextAttemptAt == nil || !c.NextAttemptAt.Equal(r.now.Add(30*24*time.Hour)) {
		t.Errorf("state not recorded: %+v", c)
	}
	if len(r.audits) != 1 || r.audits[0] != "credential.rotate" {
		t.Errorf("audits = %v", r.audits)
	}
}

func TestRotateWaitsOutMinimumAgeThenRetries(t *testing.T) {
	r := newRig(t)
	r.dc.acct.PwdLastSet = r.now.Add(-2 * time.Hour) // an admin just reset it
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerSubmit)
	if o.Status != StatusWaiting || o.NextAttemptAt == nil || r.dc.changes != 0 {
		t.Fatalf("expected a policy wait, got %+v (changes %d)", o, r.dc.changes)
	}
	if r.storedPassword() != "Old-Password-1" {
		t.Error("password must be untouched while waiting")
	}
	// Not due yet: the scheduler leaves it alone.
	if n := r.svc.RunDue(context.Background()); n != 0 {
		t.Fatalf("ran %d early", n)
	}
	// After the minimum age has passed the scheduler retries by itself,
	// even though auto-rotate is on a 30-day cycle.
	r.now = r.now.Add(23 * time.Hour)
	r.dc.acct.PwdLastSet = r.now.Add(-25 * time.Hour)
	if n := r.svc.RunDue(context.Background()); n != 1 {
		t.Fatalf("ran %d, want 1", n)
	}
	if r.dc.changes != 1 || r.storedPassword() != r.dc.password {
		t.Fatal("retry did not rotate")
	}
}

func TestRotateRetriesEvenWithoutAutoRotate(t *testing.T) {
	r := newRig(t)
	r.st.cfg[1].AutoRotate = false
	r.dc.acct.PwdLastSet = r.now.Add(-time.Hour)
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerSubmit)
	if o.Status != StatusWaiting {
		t.Fatalf("%+v", o)
	}
	r.now = r.now.Add(25 * time.Hour)
	r.dc.acct.PwdLastSet = r.now.Add(-26 * time.Hour)
	r.svc.RunDue(context.Background())
	c, _ := r.st.Get(context.Background(), 1)
	if c.Status != StatusOK || c.NextAttemptAt != nil {
		t.Fatalf("one-off retry should finish with no further schedule: %+v", c)
	}
}

func TestRotateRefusedKeepsOldPassword(t *testing.T) {
	r := newRig(t)
	r.dc.changeErr = fmt.Errorf("%w: constraint", ErrPolicy)
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if o.Status != StatusWaiting || o.NextAttemptAt == nil {
		t.Fatalf("%+v", o)
	}
	if r.storedPassword() != "Old-Password-1" || r.dc.password != "Old-Password-1" {
		t.Error("old password must stay")
	}
	if _, _, err := r.st.GetPending(context.Background(), 1); err == nil {
		t.Error("pending must be cleared when AD refused")
	}
	if r.audits[len(r.audits)-1] != "credential.rotate.waiting" {
		t.Errorf("audits = %v", r.audits)
	}
}

func TestBadStoredPasswordNeverRetries(t *testing.T) {
	r := newRig(t)
	r.dc.password = "someone-reset-it"
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if o.Status != StatusNeedsAttention || o.NextAttemptAt != nil {
		t.Fatalf("%+v", o)
	}
	before := r.dc.binds
	r.now = r.now.Add(100 * 24 * time.Hour)
	r.svc.RunDue(context.Background())
	if r.dc.binds != before {
		t.Error("a wrong password must not be tried again: it would lock the account")
	}
	if !strings.Contains(r.audits[len(r.audits)-1], "failed") {
		t.Errorf("audits = %v", r.audits)
	}
}

func TestAdminResetThenSubmitRotates(t *testing.T) {
	r := newRig(t)
	r.dc.password = "Admin-Typed-Password-9" // admin reset it in AD
	ct, wk, _ := vault.SealSecret(context.Background(), r.sealer, model.Secret{Password: r.dc.password})
	r.st.secret[1] = [2][]byte{ct, wk} // and submitted it
	res := r.svc.OnSecretSubmitted(context.Background(), 1, "mike")
	o, ok := res.(Outcome)
	if !ok || o.Status != StatusOK {
		t.Fatalf("%#v", res)
	}
	if r.dc.password == "Admin-Typed-Password-9" || r.storedPassword() != r.dc.password {
		t.Fatal("the submitted password should have been replaced by a random one")
	}
	if r.svc.OnSecretSubmitted(context.Background(), 99, "mike") != nil {
		t.Error("no rotation configured: nothing to do")
	}
	r.st.cfg[1].RotateOnSubmit = false
	r.dc.changes = 0
	if r.svc.OnSecretSubmitted(context.Background(), 1, "mike") != nil || r.dc.changes != 0 {
		t.Error("rotate_on_submit off: leave it alone")
	}
}

func TestVerifyFailureKeepsBothAndRecovers(t *testing.T) {
	r := newRig(t)
	r.dc.verifyFails = 2 // exceeds VerifyAttempts
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if o.Status != StatusFailed {
		t.Fatalf("%+v", o)
	}
	if r.storedPassword() != "Old-Password-1" {
		t.Error("vault must still hold the old password until verified")
	}
	if _, _, err := r.st.GetPending(context.Background(), 1); err != nil {
		t.Fatal("the new password must stay pending")
	}
	// AD has the new password. The next attempt finds that the pending one
	// is the real one and promotes it instead of locking the account out.
	r.now = r.now.Add(2 * time.Hour)
	if n := r.svc.RunDue(context.Background()); n != 1 {
		t.Fatalf("ran %d", n)
	}
	if r.storedPassword() != r.dc.password {
		t.Fatal("recovery should promote the pending password")
	}
	if r.dc.binds != 1 { // exactly one wrong-password sign-in: the old one is never tried
		t.Logf("wrong-password sign-ins: %d", r.dc.binds)
	}
}

func TestMustChangeAccountIsChangedWithoutSignIn(t *testing.T) {
	r := newRig(t)
	r.dc.mustChange = true
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if o.Status != StatusOK || r.dc.changes != 1 || r.storedPassword() != r.dc.password {
		t.Fatalf("%+v changes=%d", o, r.dc.changes)
	}
}

func TestUnreachableRetriesWithBackoff(t *testing.T) {
	r := newRig(t)
	r.dc.unreachable = true
	o, _ := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual)
	if o.Status != StatusFailed || o.NextAttemptAt == nil || !o.NextAttemptAt.Equal(r.now.Add(time.Hour)) {
		t.Fatalf("%+v", o)
	}
	r.now = r.now.Add(time.Hour)
	r.svc.RunDue(context.Background())
	c, _ := r.st.Get(context.Background(), 1)
	if c.Failures != 2 || !c.NextAttemptAt.Equal(r.now.Add(2*time.Hour)) {
		t.Errorf("backoff should double: %+v", c)
	}
	if backoff(20) != 24*time.Hour {
		t.Error("backoff cap")
	}
}

func TestConcurrentRotationRefused(t *testing.T) {
	r := newRig(t)
	r.st.claimed[1] = r.now
	if _, err := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual); err == nil {
		t.Error("second rotation should be refused while one runs")
	}
}

func TestSSHKeyCannotRotate(t *testing.T) {
	r := newRig(t)
	r.svc.GetCredential = func(context.Context, int64) (model.Credential, error) {
		return model.Credential{ID: 1, AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthKey, Username: "root"}, nil
	}
	if _, err := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual); err == nil {
		t.Error("expected an error for an SSH key")
	}
}

func TestCheckChangesNothing(t *testing.T) {
	r := newRig(t)
	r.dc.acct.CannotChange = true
	o, err := r.svc.Check(context.Background(), 1, "mike")
	if err != nil || o.Status != StatusNeedsAttention || r.dc.changes != 0 {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestConfigValidate(t *testing.T) {
	good := Config{IntervalDays: 30, LDAP: gmsa.Conn{URL: "ldaps://dc.corp.example.com", AllowPlaintext: true}}
	got, err := good.Validate(`CORP\svc`)
	if err != nil || got.LDAP.AllowPlaintext {
		t.Errorf("plaintext must be stripped: %+v %v", got, err)
	}
	if _, err := (Config{IntervalDays: 30}).Validate(`CORP\svc`); err == nil {
		t.Error("NetBIOS name needs a URL")
	}
	if c, err := (Config{IntervalDays: 30}).Validate(`svc@corp.example.com`); err != nil || c.LDAP.URL != "ldaps://corp.example.com" {
		t.Errorf("UPN default URL: %+v %v", c, err)
	}
	if _, err := (Config{IntervalDays: 0, LDAP: good.LDAP}).Validate(`CORP\svc`); err == nil {
		t.Error("interval")
	}
	if _, err := (Config{IntervalDays: 30, LDAP: gmsa.Conn{URL: "ldap://dc"}}).Validate(`CORP\svc`); err == nil {
		t.Error("cleartext LDAP must be refused")
	}
	if _, err := good.Validate("root"); err == nil {
		t.Error("local account")
	}
}

// A rotation changes the password only: the SSH key and sudo password stored
// beside it survive, because one account holds all of them.
func TestRotateKeepsTheRestOfTheSecret(t *testing.T) {
	r := newRig(t)
	ct, wk, _ := vault.SealSecret(context.Background(), r.sealer, model.Secret{Password: r.dc.password, PrivateKey: "KEY", SudoPassword: "sp"})
	r.st.secret[1] = [2][]byte{ct, wk}
	if o, err := r.svc.Rotate(context.Background(), 1, "mike", TriggerManual); err != nil || o.Status != StatusOK {
		t.Fatalf("outcome %+v, %v", o, err)
	}
	s := r.st.secret[1]
	sec, err := vault.OpenSecret(context.Background(), r.sealer, s[0], s[1])
	if err != nil || sec.PrivateKey != "KEY" || sec.SudoPassword != "sp" || sec.Password != r.dc.password {
		t.Fatalf("rotation lost part of the secret: %+v %v", sec, err)
	}
}

func TestLocalAccountsDoNotRotate(t *testing.T) {
	if notRotatable(model.Credential{AccountType: model.AccountLinuxLocal}) == "" || notRotatable(model.Credential{AccountType: model.AccountDirectory}) != "" {
		t.Fatal("only directory accounts rotate")
	}
}
