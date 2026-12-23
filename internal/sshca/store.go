package sshca

import (
	"context"
	"embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose migrations (01100+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_sshca_version"

// Key states.
const (
	StatePending  = "pending"  // published to hosts, does not sign yet
	StateActive   = "active"   // the signing key
	StatePrevious = "previous" // no longer signs, still published
	StateRetired  = "retired"  // gone
)

// Key is a CA key's public side and lifecycle. The private half is never
// in this struct.
type Key struct {
	ID          int64      `json:"id"`
	PublicKey   string     `json:"public_key"` // authorized_keys line, without a comment
	Fingerprint string     `json:"fingerprint"`
	State       string     `json:"state"`
	CreatedAt   time.Time  `json:"created_at"`
	ActivateAt  *time.Time `json:"activate_at"`
	ActivatedAt *time.Time `json:"activated_at"`
	RetireAt    *time.Time `json:"retire_at"`
	RetiredAt   *time.Time `json:"retired_at"`
}

// Settings are the CA's runtime settings.
type Settings struct {
	AutoRotate    bool   `json:"auto_rotate"`
	RotateDays    int    `json:"rotate_days"`
	OverlapDays   int    `json:"overlap_days"`
	CertMinutes   int    `json:"cert_minutes"`
	SourceAddress string `json:"source_address"`
}

// Store persists the CA.
type Store interface {
	Settings(ctx context.Context) (Settings, error)
	PutSettings(ctx context.Context, s Settings) error
	// List returns every key that is not retired, plus the retired ones
	// (newest first, so the page can show history).
	List(ctx context.Context) ([]Key, error)
	// Insert adds a key. It fails with store.ErrConflict if a key is
	// already active (or pending) and the new one wants the same state.
	Insert(ctx context.Context, k Key, ciphertext, wrappedKey []byte) (Key, error)
	// ActiveSecret returns the signing key and its sealed private key.
	ActiveSecret(ctx context.Context) (Key, []byte, []byte, error)
	// Move changes a key's state only if it is still in `from`, so two
	// replicas cannot both advance the same key. It reports whether it did.
	Move(ctx context.Context, id int64, from, to string, now time.Time, retireAt *time.Time) (bool, error)
}

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PG is the Postgres Store.
type PG struct{ DB DB }

// NewPG returns a Postgres store.
func NewPG(db DB) *PG { return &PG{DB: db} }

var _ Store = (*PG)(nil)

const keyCols = `id, public_key, fingerprint, state, created_at, activate_at, activated_at, retire_at, retired_at`

func scanKey(row pgx.Row) (Key, error) {
	var k Key
	err := row.Scan(&k.ID, &k.PublicKey, &k.Fingerprint, &k.State, &k.CreatedAt, &k.ActivateAt, &k.ActivatedAt, &k.RetireAt, &k.RetiredAt)
	return k, err
}

func (p *PG) Settings(ctx context.Context) (Settings, error) {
	var s Settings
	err := p.DB.QueryRow(ctx, `SELECT auto_rotate, rotate_days, overlap_days, cert_minutes, source_address FROM ssh_ca_settings WHERE id = 1`).
		Scan(&s.AutoRotate, &s.RotateDays, &s.OverlapDays, &s.CertMinutes, &s.SourceAddress)
	return s, err
}

func (p *PG) PutSettings(ctx context.Context, s Settings) error {
	_, err := p.DB.Exec(ctx, `UPDATE ssh_ca_settings SET auto_rotate=$1, rotate_days=$2, overlap_days=$3, cert_minutes=$4, source_address=$5 WHERE id = 1`,
		s.AutoRotate, s.RotateDays, s.OverlapDays, s.CertMinutes, s.SourceAddress)
	return err
}

func (p *PG) List(ctx context.Context) ([]Key, error) {
	rows, err := p.DB.Query(ctx, `SELECT `+keyCols+` FROM ssh_ca_keys
		ORDER BY (state = 'retired'), created_at DESC, id DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Key{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (p *PG) Insert(ctx context.Context, k Key, ct, wk []byte) (Key, error) {
	out, err := scanKey(p.DB.QueryRow(ctx, `
		INSERT INTO ssh_ca_keys (public_key, fingerprint, state, ciphertext, wrapped_key, activate_at, activated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+keyCols,
		k.PublicKey, k.Fingerprint, k.State, ct, wk, k.ActivateAt, k.ActivatedAt))
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return Key{}, store.ErrConflict
	}
	return out, err
}

func (p *PG) ActiveSecret(ctx context.Context) (Key, []byte, []byte, error) {
	var (
		k      Key
		ct, wk []byte
	)
	err := p.DB.QueryRow(ctx, `SELECT `+keyCols+`, ciphertext, wrapped_key FROM ssh_ca_keys WHERE state = 'active'`).
		Scan(&k.ID, &k.PublicKey, &k.Fingerprint, &k.State, &k.CreatedAt, &k.ActivateAt, &k.ActivatedAt, &k.RetireAt, &k.RetiredAt, &ct, &wk)
	if errors.Is(err, pgx.ErrNoRows) {
		return k, nil, nil, store.ErrNotFound
	}
	return k, ct, wk, err
}

func (p *PG) Move(ctx context.Context, id int64, from, to string, now time.Time, retireAt *time.Time) (bool, error) {
	// A retired key keeps its public half for history, and loses the
	// private half for good.
	tag, err := p.DB.Exec(ctx, `
		UPDATE ssh_ca_keys SET state = $3::text,
			activated_at = CASE WHEN $3::text = 'active' THEN $4::timestamptz ELSE activated_at END,
			retire_at    = CASE WHEN $3::text = 'previous' THEN $5::timestamptz ELSE retire_at END,
			retired_at   = CASE WHEN $3::text = 'retired' THEN $4::timestamptz ELSE retired_at END,
			ciphertext   = CASE WHEN $3::text = 'retired' THEN NULL ELSE ciphertext END,
			wrapped_key  = CASE WHEN $3::text = 'retired' THEN NULL ELSE wrapped_key END
		WHERE id = $1 AND state = $2`, id, from, to, now, retireAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
