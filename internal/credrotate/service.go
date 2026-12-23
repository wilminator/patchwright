// Package credrotate changes the passwords of stored domain accounts on a
// schedule, and right after an admin submits one.
//
// The account changes its OWN password, signing in with the old one and
// sending Active Directory's delete-old/add-new unicodePwd request over
// LDAPS. No second privileged account is involved. The new value is random,
// saved sealed as "pending" before AD is touched, and promoted only after a
// real sign-in with it works on the same domain controller. A failed rotation
// leaves the old password in place. Passwords are never readable through the
// API: the worst case is an admin resetting the password in AD and
// submitting it again, after which Patchwright rotates it away.
package credrotate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/vault"
)

// Service rotates credentials.
type Service struct {
	Store  Store
	Sealer vault.Sealer
	// GetCredential reads credential metadata.
	GetCredential func(ctx context.Context, id int64) (model.Credential, error)
	// GetSecret returns the sealed secret of a credential.
	GetSecret func(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error)
	Audit     func(ctx context.Context, e model.AuditEntry) error
	Dial      Dialer // default DialLDAP
	Now       func() time.Time
	Log       *slog.Logger
	// VerifyAttempts and VerifyWait control how long to wait for the new
	// password to work after the change (replication on a multi-DC site).
	VerifyAttempts int
	VerifyWait     time.Duration
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) dial() Dialer {
	if s.Dial != nil {
		return s.Dial
	}
	return DialLDAP
}

// Outcome is what an attempt did; it is also the API's answer.
type Outcome struct {
	Status        string     `json:"status"`
	Message       string     `json:"message"`
	Findings      []Finding  `json:"findings,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
}

// Trigger says why a rotation ran; it goes in the audit log.
const (
	TriggerManual   = "manual"
	TriggerSubmit   = "secret_submitted"
	TriggerSchedule = "schedule"
)

// Validate checks settings before saving them.
func (c Config) Validate(username string) (Config, error) {
	id, err := ParseIdentity(username)
	if err != nil {
		return c, err
	}
	if c.IntervalDays < 1 || c.IntervalDays > 3650 {
		return c, errors.New("interval_days must be between 1 and 3650")
	}
	if c.LDAP.URL == "" {
		c.LDAP.URL = id.DefaultURL()
	}
	if c.LDAP.URL == "" {
		return c, errors.New("ldap.url is required for DOMAIN\\user names (for example ldaps://dc1.corp.example.com)")
	}
	// AD refuses password changes on a connection that is not encrypted.
	c.LDAP.AllowPlaintext = false
	if err := c.LDAP.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (s *Service) audit(ctx context.Context, actor, action string, credID int64, details map[string]any) {
	if s.Audit == nil {
		return
	}
	raw, _ := json.Marshal(details)
	if err := s.Audit(context.WithoutCancel(ctx), model.AuditEntry{Actor: actor, Action: action, Target: fmt.Sprintf("credential:%d", credID), Details: raw}); err != nil {
		s.log().Error("credrotate: audit write failed", "action", action, "err", err)
	}
}

// Check runs the preflight without changing anything.
func (s *Service) Check(ctx context.Context, credID int64, actor string) (Outcome, error) {
	cfg, cred, pw, err := s.load(ctx, credID)
	if err != nil {
		return Outcome{}, err
	}
	id, err := ParseIdentity(cred.Username)
	if err != nil {
		return Outcome{}, err
	}
	sess, err := s.dial()(ctx, cfg.LDAP, cred.Username, pw, false, cfg.UserDN)
	if errors.Is(err, ErrMustChange) {
		return Outcome{Status: "ok", Message: "The account must change its password at next logon, so it cannot sign in. Patchwright will change the password without signing in first.",
			Findings: []Finding{{Level: "info", Code: "must_change", Message: "Password must change at next logon."}}}, nil
	}
	if err != nil {
		return Outcome{Status: StatusFailed, Message: "Could not sign in to the domain controller: " + err.Error()}, nil
	}
	defer sess.Close()
	acct, err := sess.Inspect(ctx, id)
	if err != nil {
		return Outcome{Status: StatusFailed, Message: err.Error()}, nil
	}
	pre := Evaluate(acct, s.now())
	o := Outcome{Status: "ok", Message: "The account can be rotated.", Findings: pre.Findings, NextAttemptAt: pre.RetryAt}
	if pre.Blocked() {
		o.Status = StatusWaiting
		o.Message = "Rotation is blocked right now."
		if pre.RetryAt == nil {
			o.Status = StatusNeedsAttention
		}
	}
	s.audit(ctx, actor, "credential.rotation.check", credID, map[string]any{"name": cred.Name, "status": o.Status})
	return o, nil
}

func (s *Service) load(ctx context.Context, credID int64) (Config, model.Credential, string, error) {
	cfg, err := s.Store.Get(ctx, credID)
	if err != nil {
		return cfg, model.Credential{}, "", err
	}
	cred, err := s.GetCredential(ctx, credID)
	if err != nil {
		return cfg, cred, "", err
	}
	if msg := notRotatable(cred); msg != "" {
		return cfg, cred, "", errors.New(msg)
	}
	ct, wk, err := s.GetSecret(ctx, credID)
	if err != nil {
		return cfg, cred, "", err
	}
	sec, err := vault.OpenSecret(ctx, s.Sealer, ct, wk)
	if err != nil {
		return cfg, cred, "", err
	}
	if sec.Password == "" {
		return cfg, cred, "", errors.New("the credential has no password")
	}
	return cfg, cred, sec.Password, nil
}

// Rotate changes the password now. A policy block or an error is an
// Outcome, recorded on the credential, not a Go error: the caller reports
// it. Go errors mean the rotation could not even start.
func (s *Service) Rotate(ctx context.Context, credID int64, actor, trigger string) (Outcome, error) {
	ok, err := s.Store.Claim(ctx, credID, s.now())
	if err != nil {
		return Outcome{}, err
	}
	if !ok {
		return Outcome{}, errors.New("a rotation of this credential is already running")
	}
	return s.rotateClaimed(ctx, credID, actor, trigger)
}

func (s *Service) rotateClaimed(ctx context.Context, credID int64, actor, trigger string) (Outcome, error) {
	cfg, cred, pw, err := s.load(ctx, credID)
	if err != nil {
		_ = s.Store.Record(ctx, credID, Result{Status: StatusNeedsAttention, Message: err.Error()}, s.now(), 0)
		return Outcome{}, err
	}
	o, rotated := s.attempt(ctx, cfg, cred, pw)
	res := Result{Status: o.Status, Message: o.Message, NextAttemptAt: o.NextAttemptAt}
	failures := cfg.Failures
	now := s.now()
	switch o.Status {
	case StatusOK:
		failures = 0
		res.RotatedAt = &now
		next := now.Add(time.Duration(cfg.IntervalDays) * 24 * time.Hour)
		if cfg.AutoRotate {
			res.NextAttemptAt = &next
		}
	case StatusFailed:
		failures++
		next := now.Add(backoff(failures))
		res.NextAttemptAt = &next
	case StatusWaiting:
		if res.NextAttemptAt == nil {
			next := now.Add(backoff(failures + 1))
			res.NextAttemptAt = &next
		}
	}
	if err := s.Store.Record(context.WithoutCancel(ctx), credID, res, now, failures); err != nil {
		s.log().Error("credrotate: record outcome", "credential", credID, "err", err)
	}
	o.NextAttemptAt = res.NextAttemptAt
	action := "credential.rotate"
	switch o.Status {
	case StatusOK:
	case StatusWaiting:
		action = "credential.rotate.waiting"
	default:
		action = "credential.rotate.failed"
	}
	s.audit(ctx, actor, action, credID, map[string]any{"name": cred.Name, "username": cred.Username, "trigger": trigger, "status": o.Status, "message": o.Message, "rotated": rotated})
	return o, nil
}

// backoff is how long to wait after the nth failure in a row: 1h, 2h, 4h ...
// up to a day.
func backoff(n int) time.Duration {
	d := time.Hour
	for i := 1; i < n && d < 24*time.Hour; i++ {
		d *= 2
	}
	return min(d, 24*time.Hour)
}

// attempt does the work and returns the outcome and whether the password
// changed.
func (s *Service) attempt(ctx context.Context, cfg Config, cred model.Credential, pw string) (Outcome, bool) {
	fail := func(status, format string, args ...any) (Outcome, bool) {
		return Outcome{Status: status, Message: fmt.Sprintf(format, args...)}, false
	}
	id, err := ParseIdentity(cred.Username)
	if err != nil {
		return fail(StatusNeedsAttention, "%v", err)
	}
	// An earlier attempt may have died between "changed in AD" and "saved":
	// if the pending password works, it is the real one.
	if _, _, perr := s.Store.GetPending(ctx, cred.ID); perr == nil {
		if o, done := s.recoverPending(ctx, cfg, cred); done {
			return o, o.Status == StatusOK
		}
	}
	sess, err := s.dial()(ctx, cfg.LDAP, cred.Username, pw, false, cfg.UserDN)
	anon := false
	if errors.Is(err, ErrMustChange) {
		// Cannot sign in until the password changes, but AD accepts the
		// change from an unbound connection when the old password is sent.
		anon = true
		sess, err = s.dial()(ctx, cfg.LDAP, "", "", true, cfg.UserDN)
	}
	switch {
	case errors.Is(err, ErrBadPassword):
		// No retry: a wrong password tried again and again locks the account.
		return fail(StatusNeedsAttention, "The domain controller refused the stored password, so nothing was changed. If an admin reset the account, submit the new password on the Credentials page; Patchwright will rotate it. (%v)", err)
	case err != nil:
		return fail(StatusFailed, "Could not reach the domain controller: %v", err)
	}
	defer sess.Close()

	acct, err := sess.Inspect(ctx, id)
	if err != nil {
		if anon {
			return fail(StatusNeedsAttention, "%v", err)
		}
		return fail(StatusFailed, "Could not read the account: %v", err)
	}
	pre := Evaluate(acct, s.now())
	if pre.Blocked() {
		msg := ""
		for _, f := range pre.Findings {
			if f.Level == "blocker" {
				msg += f.Message + " "
			}
		}
		o := Outcome{Message: msg, Findings: pre.Findings, NextAttemptAt: pre.RetryAt}
		if pre.RetryAt != nil {
			o.Status = StatusWaiting
		} else {
			o.Status = StatusNeedsAttention
		}
		return o, false
	}

	// Phase 1: the new password exists, sealed, before AD hears about it.
	newPW, err := GeneratePassword(max(32, acct.MinLength))
	if err != nil {
		return fail(StatusFailed, "generate password: %v", err)
	}
	pendingSecret, err := s.withPassword(ctx, cred.ID, newPW)
	if err != nil {
		return fail(StatusFailed, "read the stored secret: %v", err)
	}
	ct, wk, err := vault.SealSecret(ctx, s.Sealer, pendingSecret)
	if err != nil {
		return fail(StatusFailed, "seal password: %v", err)
	}
	if err := s.Store.SavePending(ctx, cred.ID, ct, wk, s.now()); err != nil {
		return fail(StatusFailed, "save pending password: %v", err)
	}

	// Phase 2: change it in AD.
	if err := sess.ChangePassword(ctx, acct.DN, pw, newPW); err != nil {
		_ = s.Store.ClearPending(context.WithoutCancel(ctx), cred.ID)
		switch {
		case errors.Is(err, ErrPolicy):
			return fail(StatusWaiting, "Active Directory refused the change (%v). Patchwright keeps the old password and will try again.", err)
		case errors.Is(err, ErrDenied):
			return fail(StatusNeedsAttention, "The account may not change its own password: %v", err)
		case errors.Is(err, ErrBadPassword):
			return fail(StatusNeedsAttention, "The domain controller refused the stored password during the change: %v", err)
		}
		return fail(StatusFailed, "change password: %v", err)
	}

	// Phase 3: a real sign-in with the new password, on the same DC.
	attempts, wait := s.VerifyAttempts, s.VerifyWait
	if attempts <= 0 {
		attempts = 4
	}
	if wait <= 0 {
		wait = 3 * time.Second
	}
	var verr error
	for i := 0; i < attempts; i++ {
		if verr = sess.Verify(ctx, cred.Username, newPW); verr == nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	if verr != nil {
		// AD took the change but the new password does not work yet. Keep
		// both: the next attempt signs in with whichever one works.
		return fail(StatusFailed, "The password was changed in Active Directory but a sign-in with the new one did not work (%v). Both passwords are kept and the next attempt works out which is current.", verr)
	}
	if err := s.Store.Promote(ctx, cred.ID); err != nil {
		return fail(StatusFailed, "The password was changed and verified but saving it failed (%v); it is kept as pending and the next attempt promotes it.", err)
	}
	return Outcome{Status: StatusOK, Message: "Password rotated.", Findings: pre.Findings}, true
}

// recoverPending handles a pending password left by an attempt that did not
// finish. done is true when this resolved the attempt (promoted it).
func (s *Service) recoverPending(ctx context.Context, cfg Config, cred model.Credential) (Outcome, bool) {
	ct, wk, err := s.Store.GetPending(ctx, cred.ID)
	if err != nil {
		return Outcome{}, false
	}
	sec, err := vault.OpenSecret(ctx, s.Sealer, ct, wk)
	if err != nil || sec.Password == "" {
		_ = s.Store.ClearPending(ctx, cred.ID)
		return Outcome{}, false
	}
	sess, err := s.dial()(ctx, cfg.LDAP, cred.Username, sec.Password, false, cfg.UserDN)
	if err != nil {
		// Not the current password (or unreachable): drop it only when AD
		// said no; otherwise keep it for the next attempt.
		if errors.Is(err, ErrBadPassword) {
			_ = s.Store.ClearPending(ctx, cred.ID)
		}
		return Outcome{}, false
	}
	sess.Close()
	if err := s.Store.Promote(ctx, cred.ID); err != nil {
		return Outcome{Status: StatusFailed, Message: "Recovered an unfinished rotation but saving it failed: " + err.Error()}, true
	}
	return Outcome{Status: StatusOK, Message: "Finished an earlier rotation that had changed the password but not saved it."}, true
}

// OnSecretSubmitted is called after an admin stores a new password. If the
// credential has rotation set up and rotate_on_submit is on, the password
// the admin typed is changed to a random one at once. It returns nil when
// nothing applies.
func (s *Service) OnSecretSubmitted(ctx context.Context, credID int64, actor string) any {
	cfg, err := s.Store.Get(ctx, credID)
	if err != nil {
		return nil
	}
	// A password submitted by hand supersedes any pending one.
	_ = s.Store.ClearPending(ctx, credID)
	if !cfg.RotateOnSubmit {
		return nil
	}
	o, err := s.Rotate(ctx, credID, actor, TriggerSubmit)
	if err != nil {
		return Outcome{Status: StatusFailed, Message: err.Error()}
	}
	return o
}

// GeneratePassword returns a random password of n letters and digits, with
// at least three of each class, so it meets AD's complexity rule without
// characters that break shells or command lines.
func GeneratePassword(n int) (string, error) {
	const (
		lower  = "abcdefghijkmnopqrstuvwxyz"
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits = "23456789"
	)
	if n < 16 {
		n = 16
	}
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	out := make([]byte, n)
	all := lower + upper + digits
	for i := range out {
		set := all
		if i < 9 {
			set = []string{lower, upper, digits}[i%3]
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// Shuffle so the guaranteed characters are not in fixed places.
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

// RunScheduler rotates credentials that are due until ctx ends. Call it once
// per process; ClaimDue hands each due credential to one caller.
func (s *Service) RunScheduler(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		s.RunDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunDue rotates every credential that is due now and returns how many ran.
func (s *Service) RunDue(ctx context.Context) int {
	n := 0
	for ctx.Err() == nil {
		cfg, ok, err := s.Store.ClaimDue(ctx, s.now())
		if err != nil {
			s.log().Error("credrotate: claim due", "err", err)
			return n
		}
		if !ok {
			return n
		}
		n++
		o, err := s.rotateClaimed(ctx, cfg.CredentialID, "system", TriggerSchedule)
		if err != nil {
			s.log().Warn("credrotate: scheduled rotation could not start", "credential", cfg.CredentialID, "err", err)
			continue
		}
		s.log().Info("credrotate: scheduled rotation", "credential", cfg.CredentialID, "status", o.Status)
	}
	return n
}

// notRotatable says why a credential's password cannot be rotated, or "".
// Rotation changes a directory account's own password (Active Directory's
// LDAPS unicodePwd change), so a local account has nothing to rotate here: its
// password is changed on its own server.
func notRotatable(c model.Credential) string {
	if c.AccountType != model.AccountDirectory {
		return "only directory accounts can rotate: a local account's password is changed on its own server"
	}
	return ""
}

// withPassword is the credential's stored secret with the password replaced,
// so a rotation keeps the SSH key and sudo password that live beside it.
func (s *Service) withPassword(ctx context.Context, credID int64, pw string) (model.Secret, error) {
	ct, wk, err := s.GetSecret(ctx, credID)
	if err != nil {
		return model.Secret{}, err
	}
	sec, err := vault.OpenSecret(ctx, s.Sealer, ct, wk)
	if err != nil {
		return model.Secret{}, err
	}
	sec.Password = pw
	return sec, nil
}
