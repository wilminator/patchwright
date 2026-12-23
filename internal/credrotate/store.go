package credrotate

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose migrations (01000+). They run after
// the core migrations (they reference credentials).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_credrotate_version"

// Status values for Config.Status.
const (
	StatusNever          = "never"           // not rotated yet
	StatusOK             = "ok"              // last rotation worked
	StatusWaiting        = "waiting"         // policy blocked it; retry is scheduled
	StatusFailed         = "failed"          // an error; retry is scheduled
	StatusNeedsAttention = "needs_attention" // a person must act; no retry (a retry could lock the account)
)

// Config is a credential's rotation settings and state. It holds no secret.
type Config struct {
	CredentialID   int64     `json:"credential_id"`
	AutoRotate     bool      `json:"auto_rotate"`
	IntervalDays   int       `json:"interval_days"`
	RotateOnSubmit bool      `json:"rotate_on_submit"`
	LDAP           gmsa.Conn `json:"ldap"`
	UserDN         string    `json:"user_dn"`

	LastRotatedAt *time.Time `json:"last_rotated_at"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	Status        string     `json:"status"`
	Message       string     `json:"message"`
	Failures      int        `json:"failures"`
	// PendingSince is set while a new password is saved but not yet
	// confirmed. It is a flag, not the password.
	PendingSince *time.Time `json:"pending_since"`
}

// Result is what one attempt did, recorded on the Config.
type Result struct {
	Status        string
	Message       string
	RotatedAt     *time.Time // set on success
	NextAttemptAt *time.Time // nil: no automatic next attempt
}

// Store persists rotation settings and state.
type Store interface {
	List(ctx context.Context) ([]Config, error)
	Get(ctx context.Context, credentialID int64) (Config, error)
	// Put creates or updates the settings, keeping the state.
	Put(ctx context.Context, c Config) (Config, error)
	Delete(ctx context.Context, credentialID int64) error
	// Claim marks the credential as being rotated; false if another
	// rotation is running (claims expire after 15 minutes).
	Claim(ctx context.Context, credentialID int64, now time.Time) (bool, error)
	// ClaimDue claims one credential whose next attempt is due.
	ClaimDue(ctx context.Context, now time.Time) (Config, bool, error)
	SavePending(ctx context.Context, credentialID int64, ciphertext, wrappedKey []byte, now time.Time) error
	GetPending(ctx context.Context, credentialID int64) (ciphertext, wrappedKey []byte, err error)
	ClearPending(ctx context.Context, credentialID int64) error
	// Promote makes the pending password the credential's password (one
	// transaction) and clears pending.
	Promote(ctx context.Context, credentialID int64) error
	// Record stores the outcome and releases the claim.
	Record(ctx context.Context, credentialID int64, r Result, now time.Time, failures int) error
}

// DB is the subset of pgx we use; *pgxpool.Pool satisfies it.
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

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return store.ErrNotFound
	}
	return err
}

const cols = `credential_id, auto_rotate, interval_days, rotate_on_submit, ldap, user_dn,
	last_rotated_at, last_attempt_at, next_attempt_at, last_status, last_message, failures, pending_since`

func scan(row pgx.Row) (Config, error) {
	var c Config
	var ld []byte
	err := row.Scan(&c.CredentialID, &c.AutoRotate, &c.IntervalDays, &c.RotateOnSubmit, &ld, &c.UserDN,
		&c.LastRotatedAt, &c.LastAttemptAt, &c.NextAttemptAt, &c.Status, &c.Message, &c.Failures, &c.PendingSince)
	if err != nil {
		return c, mapErr(err)
	}
	if len(ld) > 0 {
		if err := json.Unmarshal(ld, &c.LDAP); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (p *PG) List(ctx context.Context) ([]Config, error) {
	rows, err := p.DB.Query(ctx, `SELECT `+cols+` FROM credential_rotation ORDER BY credential_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Config{}
	for rows.Next() {
		c, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PG) Get(ctx context.Context, id int64) (Config, error) {
	return scan(p.DB.QueryRow(ctx, `SELECT `+cols+` FROM credential_rotation WHERE credential_id = $1`, id))
}

func (p *PG) Put(ctx context.Context, c Config) (Config, error) {
	ld, err := json.Marshal(c.LDAP)
	if err != nil {
		return Config{}, err
	}
	return scan(p.DB.QueryRow(ctx, `
		INSERT INTO credential_rotation (credential_id, auto_rotate, interval_days, rotate_on_submit, ldap, user_dn, next_attempt_at)
		VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $2 THEN now() + make_interval(days => $3) END)
		ON CONFLICT (credential_id) DO UPDATE SET
			auto_rotate = EXCLUDED.auto_rotate, interval_days = EXCLUDED.interval_days,
			rotate_on_submit = EXCLUDED.rotate_on_submit, ldap = EXCLUDED.ldap,
			user_dn = EXCLUDED.user_dn, updated_at = now(),
			-- Turning auto-rotate on schedules the first run; off drops a schedule
			-- that only existed because of it (a pending retry stays).
			next_attempt_at = CASE
				WHEN NOT EXCLUDED.auto_rotate AND credential_rotation.last_status NOT IN ('waiting', 'failed') THEN NULL
				WHEN EXCLUDED.auto_rotate AND credential_rotation.next_attempt_at IS NULL
					THEN COALESCE(credential_rotation.last_rotated_at, now()) + make_interval(days => EXCLUDED.interval_days)
				ELSE credential_rotation.next_attempt_at END
		RETURNING `+cols, c.CredentialID, c.AutoRotate, c.IntervalDays, c.RotateOnSubmit, ld, c.UserDN))
}

func (p *PG) Delete(ctx context.Context, id int64) error {
	_, err := p.DB.Exec(ctx, `DELETE FROM credential_rotation WHERE credential_id = $1`, id)
	return err
}

func (p *PG) Claim(ctx context.Context, id int64, now time.Time) (bool, error) {
	tag, err := p.DB.Exec(ctx, `
		UPDATE credential_rotation SET claimed_at = $2
		WHERE credential_id = $1 AND (claimed_at IS NULL OR claimed_at < $2::timestamptz - interval '15 minutes')`, id, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *PG) ClaimDue(ctx context.Context, now time.Time) (Config, bool, error) {
	c, err := scan(p.DB.QueryRow(ctx, `
		UPDATE credential_rotation SET claimed_at = $1
		WHERE credential_id = (
			SELECT credential_id FROM credential_rotation
			WHERE next_attempt_at IS NOT NULL AND next_attempt_at <= $1
			  AND (claimed_at IS NULL OR claimed_at < $1::timestamptz - interval '15 minutes')
			ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		RETURNING `+cols, now))
	if errors.Is(err, store.ErrNotFound) {
		return Config{}, false, nil
	}
	return c, err == nil, err
}

func (p *PG) SavePending(ctx context.Context, id int64, ct, wk []byte, now time.Time) error {
	_, err := p.DB.Exec(ctx, `UPDATE credential_rotation SET pending_ciphertext = $2, pending_wrapped_key = $3, pending_since = $4 WHERE credential_id = $1`,
		id, ct, wk, now)
	return err
}

func (p *PG) GetPending(ctx context.Context, id int64) ([]byte, []byte, error) {
	var ct, wk []byte
	err := p.DB.QueryRow(ctx, `SELECT pending_ciphertext, pending_wrapped_key FROM credential_rotation WHERE credential_id = $1`, id).Scan(&ct, &wk)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	if ct == nil {
		return nil, nil, store.ErrNotFound
	}
	return ct, wk, nil
}

func (p *PG) ClearPending(ctx context.Context, id int64) error {
	_, err := p.DB.Exec(ctx, `UPDATE credential_rotation SET pending_ciphertext = NULL, pending_wrapped_key = NULL, pending_since = NULL WHERE credential_id = $1`, id)
	return err
}

func (p *PG) Promote(ctx context.Context, id int64) error {
	// One statement, so the credential never holds a half-promoted state.
	tag, err := p.DB.Exec(ctx, `
		WITH pend AS (
			SELECT pending_ciphertext AS ct, pending_wrapped_key AS wk FROM credential_rotation
			WHERE credential_id = $1 AND pending_ciphertext IS NOT NULL),
		upd AS (
			UPDATE credentials c SET ciphertext = pend.ct, wrapped_key = pend.wk, updated_at = now()
			FROM pend WHERE c.id = $1 RETURNING c.id)
		UPDATE credential_rotation SET pending_ciphertext = NULL, pending_wrapped_key = NULL, pending_since = NULL
		WHERE credential_id = $1 AND EXISTS (SELECT 1 FROM upd)`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("credrotate: nothing pending to promote")
	}
	return nil
}

func (p *PG) Record(ctx context.Context, id int64, r Result, now time.Time, failures int) error {
	_, err := p.DB.Exec(ctx, `
		UPDATE credential_rotation SET
			last_status = $2, last_message = $3, last_attempt_at = $4, failures = $5,
			last_rotated_at = COALESCE($6, last_rotated_at), next_attempt_at = $7,
			claimed_at = NULL, updated_at = now()
		WHERE credential_id = $1`, id, r.Status, r.Message, now, failures, r.RotatedAt, r.NextAttemptAt)
	return err
}
