// Package sshca is Patchwright's SSH certificate authority. Linux servers
// that trust it (sshd's TrustedUserCAKeys) accept a short-lived certificate
// Patchwright signs for each connection, so no password or long-lived key
// has to be stored for them, and nothing has to be pushed to a server's
// authorized_keys. Credentials of kind ssh_cert use it.
//
// The CA's private key is sealed by the vault and is never readable through
// the API. Rotation is staged so hosts never lose access: a new key is
// published first (pending), starts signing after an overlap, and the old
// key stays published (previous) for another overlap before it is retired.
package sshca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// Service runs the CA.
type Service struct {
	Store  Store
	Sealer vault.Sealer
	Audit  func(ctx context.Context, e model.AuditEntry) error
	Now    func() time.Time
	Log    *slog.Logger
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

func (s *Service) audit(ctx context.Context, actor, action string, details map[string]any) {
	if s.Audit == nil {
		return
	}
	raw, _ := json.Marshal(details)
	if err := s.Audit(context.WithoutCancel(ctx), model.AuditEntry{Actor: actor, Action: action, Target: "ssh-ca", Details: raw}); err != nil {
		s.log().Error("sshca: audit write failed", "action", action, "err", err)
	}
}

// Rotation triggers, for the audit log.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
	TriggerInit     = "first_use"
)

func (s Settings) validate() error {
	switch {
	case s.RotateDays < 1:
		return errors.New("rotate_days must be at least 1")
	case s.OverlapDays < 1:
		return errors.New("overlap_days must be at least 1")
	case s.CertMinutes < 1 || s.CertMinutes > 1440:
		return errors.New("cert_minutes must be between 1 and 1440")
	}
	if s.SourceAddress != "" {
		for _, a := range strings.Split(s.SourceAddress, ",") {
			if strings.TrimSpace(a) == "" || strings.ContainsAny(strings.TrimSpace(a), " \t") {
				return errors.New("source_address is a comma-separated list of addresses or CIDR ranges")
			}
		}
	}
	return nil
}

// newKey generates a CA key pair and seals the private half.
func (s *Service) newKey(ctx context.Context, state string) (Key, []byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, nil, nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "patchwright ssh ca")
	if err != nil {
		return Key{}, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(blk)
	defer clear(keyPEM)
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return Key{}, nil, nil, err
	}
	ct, wk, err := s.Sealer.Seal(ctx, keyPEM)
	if err != nil {
		return Key{}, nil, nil, err
	}
	now := s.now()
	k := Key{
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))),
		Fingerprint: ssh.FingerprintSHA256(sp),
		State:       state,
	}
	if state == StateActive {
		k.ActivatedAt = &now
	}
	return k, ct, wk, nil
}

// Ensure creates the first CA key when there is none. It is safe to call
// from several replicas at once (the unique index decides).
func (s *Service) Ensure(ctx context.Context) error {
	keys, err := s.Store.List(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k.State == StateActive {
			return nil
		}
	}
	// No signing key. A pending one (rotation interrupted by a crash)
	// is promoted by Advance; only a truly empty CA gets a fresh key.
	for _, k := range keys {
		if k.State == StatePending || k.State == StatePrevious {
			return nil
		}
	}
	k, ct, wk, err := s.newKey(ctx, StateActive)
	if err != nil {
		return err
	}
	saved, err := s.Store.Insert(ctx, k, ct, wk)
	if errors.Is(err, store.ErrConflict) {
		return nil // another replica was first
	}
	if err != nil {
		return err
	}
	s.audit(ctx, "system", "sshca.create", map[string]any{"fingerprint": saved.Fingerprint, "trigger": TriggerInit})
	return nil
}

// Rotate starts a staged rotation: a new key is published as pending and
// takes over signing after the overlap. With now=true the new key signs at
// once and the old one is retired at once: for a suspected leak, at the price
// of hosts that have not fetched the new key refusing certificates.
func (s *Service) Rotate(ctx context.Context, actor, trigger string, now bool) (Key, error) {
	if err := s.Ensure(ctx); err != nil {
		return Key{}, err
	}
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return Key{}, err
	}
	keys, err := s.Store.List(ctx)
	if err != nil {
		return Key{}, err
	}
	for _, k := range keys {
		if k.State == StatePending {
			if !now {
				return Key{}, fmt.Errorf("%w: a rotation is already in progress (new key %s becomes active %s)", store.ErrConflict, k.Fingerprint, k.ActivateAt.Format(time.RFC3339))
			}
			// Emergency on top of a staged rotation: finish it right now.
			if err := s.promote(ctx, actor, k, keys, true); err != nil {
				return Key{}, err
			}
			return k, nil
		}
	}
	if now {
		k, ct, wk, err := s.newKey(ctx, StatePending)
		if err != nil {
			return Key{}, err
		}
		at := s.now()
		k.ActivateAt = &at
		saved, err := s.Store.Insert(ctx, k, ct, wk)
		if err != nil {
			return Key{}, err
		}
		if err := s.promote(ctx, actor, saved, keys, true); err != nil {
			return Key{}, err
		}
		return saved, nil
	}
	k, ct, wk, err := s.newKey(ctx, StatePending)
	if err != nil {
		return Key{}, err
	}
	at := s.now().Add(time.Duration(set.OverlapDays) * 24 * time.Hour)
	k.ActivateAt = &at
	saved, err := s.Store.Insert(ctx, k, ct, wk)
	if err != nil {
		return Key{}, err
	}
	s.audit(ctx, actor, "sshca.rotate.start", map[string]any{"fingerprint": saved.Fingerprint, "activate_at": at, "trigger": trigger})
	return saved, nil
}

// promote makes pending key p the signing key. The old signing key becomes
// previous (published until the overlap ends), or is retired at once for an
// emergency rotation.
func (s *Service) promote(ctx context.Context, actor string, p Key, keys []Key, emergency bool) error {
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, k := range keys {
		if k.State != StateActive {
			continue
		}
		to := StatePrevious
		retire := now.Add(time.Duration(set.OverlapDays) * 24 * time.Hour)
		if emergency {
			to = StateRetired
		}
		if _, err := s.Store.Move(ctx, k.ID, StateActive, to, now, &retire); err != nil {
			return err
		}
	}
	ok, err := s.Store.Move(ctx, p.ID, StatePending, StateActive, now, nil)
	if err != nil {
		return err
	}
	if ok {
		if emergency {
			// An emergency retires everything older, too.
			for _, k := range keys {
				if k.State == StatePrevious {
					_, _ = s.Store.Move(ctx, k.ID, StatePrevious, StateRetired, now, nil)
				}
			}
		}
		s.audit(ctx, actor, "sshca.activate", map[string]any{"fingerprint": p.Fingerprint, "emergency": emergency})
	}
	return nil
}

// Advance does what is due: starts a scheduled rotation, promotes a pending
// key whose overlap is over, and retires previous keys whose overlap is over.
// A scheduler calls it every few minutes.
func (s *Service) Advance(ctx context.Context) error {
	if err := s.Ensure(ctx); err != nil {
		return err
	}
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return err
	}
	keys, err := s.Store.List(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	var active *Key
	pending := false
	for i, k := range keys {
		switch k.State {
		case StateActive:
			active = &keys[i]
		case StatePending:
			pending = true
			if k.ActivateAt != nil && !k.ActivateAt.After(now) {
				if err := s.promote(ctx, "system", k, keys, false); err != nil {
					return err
				}
			}
		case StatePrevious:
			if k.RetireAt != nil && !k.RetireAt.After(now) {
				if ok, err := s.Store.Move(ctx, k.ID, StatePrevious, StateRetired, now, nil); err != nil {
					return err
				} else if ok {
					s.audit(ctx, "system", "sshca.retire", map[string]any{"fingerprint": k.Fingerprint})
				}
			}
		}
	}
	if set.AutoRotate && !pending && active != nil && active.ActivatedAt != nil &&
		now.Sub(*active.ActivatedAt) >= time.Duration(set.RotateDays)*24*time.Hour {
		if _, err := s.Rotate(ctx, "system", TriggerSchedule, false); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return nil
}

// Status is the CA as the API shows it.
type Status struct {
	Settings Settings `json:"settings"`
	Keys     []Key    `json:"keys"`
}

// Status lists keys and settings. It never creates anything.
func (s *Service) Status(ctx context.Context) (Status, error) {
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return Status{}, err
	}
	keys, err := s.Store.List(ctx)
	if err != nil {
		return Status{}, err
	}
	return Status{Settings: set, Keys: keys}, nil
}

// PutSettings validates and saves settings.
func (s *Service) PutSettings(ctx context.Context, actor string, set Settings) error {
	if err := set.validate(); err != nil {
		return err
	}
	if err := s.Store.PutSettings(ctx, set); err != nil {
		return err
	}
	s.audit(ctx, actor, "sshca.configure", map[string]any{"auto_rotate": set.AutoRotate, "rotate_days": set.RotateDays,
		"overlap_days": set.OverlapDays, "cert_minutes": set.CertMinutes, "source_address": set.SourceAddress})
	return nil
}

// TrustedKeys returns what a host's TrustedUserCAKeys file holds: every key
// that may sign now or soon (pending) or recently (previous), one per line.
func (s *Service) TrustedKeys(ctx context.Context) (string, error) {
	if err := s.Ensure(ctx); err != nil {
		return "", err
	}
	keys, err := s.Store.List(ctx)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, k := range keys {
		if k.State == StateRetired {
			continue
		}
		fmt.Fprintf(&b, "%s patchwright-ca-%s\n", k.PublicKey, strings.TrimPrefix(strings.ReplaceAll(k.Fingerprint, "/", "_"), "SHA256:")[:12])
	}
	return b.String(), nil
}

// Principals lists every spelling of a login name that sshd may match
// against a certificate. With winbind, sshd compares the certificate's
// principal with the name the name service returns for the account, which
// is `user`, `DOMAIN\user` or `user@domain` depending on winbind's
// settings, so the certificate carries all that apply to the name given.
func Principals(username string) []string {
	username = strings.TrimSpace(username)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		for _, o := range out {
			if o == p {
				return
			}
		}
		out = append(out, p)
	}
	switch {
	case strings.Contains(username, `\`):
		dom, user, _ := strings.Cut(username, `\`)
		add(username)
		add(user)
		add(strings.ToUpper(dom) + `\` + user)
		add(strings.ToLower(user))
	case strings.Contains(username, "@"):
		user, dom, _ := strings.Cut(username, "@")
		add(username)
		add(user)
		add(strings.ToLower(user) + "@" + strings.ToLower(dom))
		if nb, _, _ := strings.Cut(dom, "."); nb != "" {
			add(strings.ToUpper(nb) + `\` + user)
		}
	default:
		add(username)
	}
	return out
}

// Issued is a signed certificate with the one-time key it belongs to.
type Issued struct {
	PrivateKey  string // OpenSSH PEM, held in memory for this connection only
	Certificate string // authorized_keys-format certificate
	Serial      uint64
	KeyID       string
	Principals  []string
	ValidBefore time.Time
	CAKey       string // fingerprint of the signing key
}

// Issue signs a certificate for a login on behalf of a credential. Each
// call makes a new key pair and a new certificate valid for CertMinutes.
func (s *Service) Issue(ctx context.Context, cred model.Credential) (Issued, error) {
	if err := s.Ensure(ctx); err != nil {
		return Issued{}, err
	}
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return Issued{}, err
	}
	ca, ct, wk, err := s.Store.ActiveSecret(ctx)
	if err != nil {
		return Issued{}, fmt.Errorf("sshca: no signing key: %w", err)
	}
	pemBytes, err := s.Sealer.Open(ctx, ct, wk)
	if err != nil {
		return Issued{}, fmt.Errorf("sshca: open signing key: %w", err)
	}
	defer clear(pemBytes)
	caSigner, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return Issued{}, fmt.Errorf("sshca: parse signing key: %w", err)
	}
	return s.sign(caSigner, ca.Fingerprint, cred, set)
}

// IssueFor is Issue in the shape jobs.CertIssuer wants. detail is what the
// audit log records about the certificate; it holds no key material.
func (s *Service) IssueFor(ctx context.Context, cred model.Credential) (string, string, map[string]any, error) {
	iss, err := s.Issue(ctx, cred)
	if err != nil {
		return "", "", nil, err
	}
	return iss.PrivateKey, iss.Certificate, map[string]any{
		"serial": iss.Serial, "key_id": iss.KeyID, "principals": iss.Principals,
		"valid_before": iss.ValidBefore.UTC().Format(time.RFC3339), "ca": iss.CAKey,
	}, nil
}

func (s *Service) sign(caSigner ssh.Signer, caFP string, cred model.Credential, set Settings) (Issued, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Issued{}, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return Issued{}, err
	}
	var sb [8]byte
	if _, err := rand.Read(sb[:]); err != nil {
		return Issued{}, err
	}
	serial := binary.BigEndian.Uint64(sb[:])
	now := s.now()
	before := now.Add(time.Duration(set.CertMinutes) * time.Minute)
	login := cred.Username
	if cred.SSHUsername != "" {
		login = cred.SSHUsername
	}
	princ := Principals(login)
	id := fmt.Sprintf("patchwright:%s:%d", sanitizeID(cred.Name), serial)
	cert := &ssh.Certificate{
		Key:             sp,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           id,
		ValidPrincipals: princ,
		// A few minutes of slack for a server whose clock runs behind.
		ValidAfter:  uint64(now.Add(-3 * time.Minute).Unix()),
		ValidBefore: uint64(before.Unix()),
	}
	if set.SourceAddress != "" {
		cert.CriticalOptions = map[string]string{"source-address": strings.ReplaceAll(set.SourceAddress, " ", "")}
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return Issued{}, fmt.Errorf("sshca: sign: %w", err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return Issued{}, err
	}
	return Issued{
		PrivateKey:  string(pem.EncodeToMemory(blk)),
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      serial,
		KeyID:       id,
		Principals:  princ,
		ValidBefore: before,
		CAKey:       caFP,
	}, nil
}

func sanitizeID(n string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e || r == ':' {
			return '_'
		}
		return r
	}, n)
}

// RunScheduler calls Advance every tick until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = 5 * time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		if err := s.Advance(ctx); err != nil && ctx.Err() == nil {
			s.log().Error("sshca: advance", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
