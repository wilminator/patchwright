package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

// ErrTokenReuse means a refresh token that was already replaced was shown
// again, so the session it belonged to has been ended.
var ErrTokenReuse = errors.New("store: refresh token reused")

const deviceCols = `id, device_hash, user_code, client_name, status, user_id, created_at, expires_at, last_poll_at`

func scanDevice(row pgx.Row) (model.DeviceCode, error) {
	var d model.DeviceCode
	err := row.Scan(&d.ID, &d.DeviceHash, &d.UserCode, &d.ClientName, &d.Status, &d.UserID, &d.CreatedAt, &d.ExpiresAt, &d.LastPollAt)
	return d, mapErr(err)
}

// CreateDeviceCode stores a pending login. A user-code clash is ErrConflict.
func (p *PG) CreateDeviceCode(ctx context.Context, d model.DeviceCode) (model.DeviceCode, error) {
	return scanDevice(p.pool.QueryRow(ctx, `
		INSERT INTO device_codes (device_hash, user_code, client_name, expires_at)
		VALUES ($1, $2, $3, $4) RETURNING `+deviceCols, d.DeviceHash, d.UserCode, d.ClientName, d.ExpiresAt))
}

// LookupDeviceCode finds a login by the code a person types.
func (p *PG) LookupDeviceCode(ctx context.Context, userCode string) (model.DeviceCode, error) {
	return scanDevice(p.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM device_codes WHERE user_code = $1`, userCode))
}

// PollDeviceCode returns the login for a device hash and stamps the poll
// time (the previous one is in the result), so the caller can enforce the
// polling interval.
func (p *PG) PollDeviceCode(ctx context.Context, deviceHash string, now time.Time) (model.DeviceCode, error) {
	return scanDevice(p.pool.QueryRow(ctx, `
		UPDATE device_codes d SET last_poll_at = $2
		FROM (SELECT id, last_poll_at AS prev FROM device_codes WHERE device_hash = $1 FOR UPDATE) o
		WHERE d.id = o.id
		RETURNING d.id, d.device_hash, d.user_code, d.client_name, d.status, d.user_id, d.created_at, d.expires_at, o.prev`,
		deviceHash, now))
}

// ResolveDeviceCode approves or denies a pending, unexpired login by user
// code. Anything else is ErrNotFound.
func (p *PG) ResolveDeviceCode(ctx context.Context, userCode string, userID int64, approve bool) (model.DeviceCode, error) {
	status := "denied"
	if approve {
		status = "approved"
	}
	return scanDevice(p.pool.QueryRow(ctx, `
		UPDATE device_codes SET status = $2, user_id = $3
		WHERE user_code = $1 AND status = 'pending' AND expires_at > now()
		RETURNING `+deviceCols, userCode, status, userID))
}

// DeleteDeviceCode removes a login once its tokens were handed out.
func (p *PG) DeleteDeviceCode(ctx context.Context, id int64) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM device_codes WHERE id = $1`, id)
	return err
}

// DeleteExpiredLogins is housekeeping for device codes and CLI sessions.
func (p *PG) DeleteExpiredLogins(ctx context.Context) error {
	if _, err := p.pool.Exec(ctx, `DELETE FROM device_codes WHERE expires_at < now() - interval '1 hour'`); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM cli_sessions WHERE refresh_expires_at < now() OR absolute_expires_at < now()`)
	return err
}

const cliCols = `id, user_id, client_name, created_at, last_used_at, access_expires_at, refresh_expires_at, absolute_expires_at`

func scanCLI(row pgx.Row) (model.CLISession, error) {
	var s model.CLISession
	err := row.Scan(&s.ID, &s.UserID, &s.ClientName, &s.CreatedAt, &s.LastUsedAt, &s.AccessExpiresAt, &s.RefreshExpiresAt, &s.AbsoluteExpiresAt)
	return s, mapErr(err)
}

// CreateCLISession stores a new login with its first token pair.
func (p *PG) CreateCLISession(ctx context.Context, s model.CLISession, accessHash, refreshHash string) (model.CLISession, error) {
	return scanCLI(p.pool.QueryRow(ctx, `
		INSERT INTO cli_sessions (user_id, client_name, access_hash, access_expires_at, refresh_hash, refresh_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+cliCols,
		s.UserID, s.ClientName, accessHash, s.AccessExpiresAt, refreshHash, s.RefreshExpiresAt, s.AbsoluteExpiresAt))
}

// LookupCLIAccess finds the live session behind an access token.
func (p *PG) LookupCLIAccess(ctx context.Context, accessHash string) (model.CLISession, error) {
	return scanCLI(p.pool.QueryRow(ctx, `
		UPDATE cli_sessions SET last_used_at = now()
		WHERE access_hash = $1 AND access_expires_at > now() AND refresh_expires_at > now() AND absolute_expires_at > now()
		RETURNING `+cliCols, accessHash))
}

// RotateCLISession swaps in a new token pair for a refresh token. The
// refresh expiry slides to newRefreshExp but never past the session's
// absolute end. A refresh token that was already replaced ends the whole
// session and returns ErrTokenReuse.
func (p *PG) RotateCLISession(ctx context.Context, refreshHash, newAccess, newRefresh string, accessExp, newRefreshExp time.Time) (model.CLISession, error) {
	var (
		out    model.CLISession
		reused bool
	)
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM cli_sessions WHERE prev_refresh_hash = $1`, refreshHash).Scan(&id)
		if err == nil {
			_, derr := tx.Exec(ctx, `DELETE FROM cli_sessions WHERE id = $1`, id)
			if derr != nil {
				return derr
			}
			reused = true
			return nil // commit the delete
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		out, err = scanCLI(tx.QueryRow(ctx, `
			UPDATE cli_sessions SET prev_refresh_hash = refresh_hash, refresh_hash = $2, access_hash = $3,
				access_expires_at = $4, refresh_expires_at = LEAST($5, absolute_expires_at), last_used_at = now()
			WHERE refresh_hash = $1 AND refresh_expires_at > now() AND absolute_expires_at > now()
			RETURNING `+cliCols, refreshHash, newRefresh, newAccess, accessExp, newRefreshExp))
		return err
	})
	if reused {
		return model.CLISession{}, ErrTokenReuse
	}
	return out, err
}

// ListCLISessions returns a user's live logins, newest first.
func (p *PG) ListCLISessions(ctx context.Context, userID int64) ([]model.CLISession, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+cliCols+` FROM cli_sessions
		WHERE user_id = $1 AND refresh_expires_at > now() AND absolute_expires_at > now() ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.CLISession{}
	for rows.Next() {
		s, err := scanCLI(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DeleteCLISession ends one of the user's logins.
func (p *PG) DeleteCLISession(ctx context.Context, userID, id int64) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM cli_sessions WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteCLISessionByRefresh ends the login a refresh token belongs to (the
// tool's own logout). An unknown token is not an error.
func (p *PG) DeleteCLISessionByRefresh(ctx context.Context, refreshHash string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM cli_sessions WHERE refresh_hash = $1`, refreshHash)
	return err
}
