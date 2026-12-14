package store

import (
	"context"

	"github.com/wilminator/patchwright/internal/model"
)

const tokenCols = `id, user_id, name, last_chars, scopes, created_at, expires_at, last_used_at`

func scanToken(row interface{ Scan(...any) error }) (model.APIToken, error) {
	var t model.APIToken
	err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.LastChars, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt)
	return t, mapErr(err)
}

// CreateAPIToken stores a token by the SHA-256 hash of its secret.
func (p *PG) CreateAPIToken(ctx context.Context, t model.APIToken, hash string) (model.APIToken, error) {
	return scanToken(p.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (user_id, name, token_hash, last_chars, scopes, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+tokenCols,
		t.UserID, t.Name, hash, t.LastChars, t.Scopes, t.ExpiresAt))
}

// ListAPITokens returns a user's tokens, newest first.
func (p *PG) ListAPITokens(ctx context.Context, userID int64) ([]model.APIToken, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE user_id = $1 ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIToken{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteAPIToken revokes one of the user's tokens.
func (p *PG) DeleteAPIToken(ctx context.Context, userID, id int64) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM api_tokens WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// LookupAPIToken finds an unexpired token by hash and stamps last_used_at.
func (p *PG) LookupAPIToken(ctx context.Context, hash string) (model.APIToken, error) {
	return scanToken(p.pool.QueryRow(ctx, `
		UPDATE api_tokens SET last_used_at = now()
		WHERE token_hash = $1 AND expires_at > now() RETURNING `+tokenCols, hash))
}
