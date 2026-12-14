package store

import (
	"context"

	"github.com/wilminator/patchwright/internal/model"
)

const keyCols = `id, service_account_id, name, last_chars, scopes, created_by, created_at, expires_at, last_used_at`

func scanKey(row interface{ Scan(...any) error }) (model.APIKey, error) {
	var k model.APIKey
	err := row.Scan(&k.ID, &k.ServiceAccountID, &k.Name, &k.LastChars, &k.Scopes, &k.CreatedBy, &k.CreatedAt, &k.ExpiresAt, &k.LastUsedAt)
	return k, mapErr(err)
}

// CreateAPIKey stores a key by the SHA-256 hash of its secret.
func (p *PG) CreateAPIKey(ctx context.Context, k model.APIKey, hash string) (model.APIKey, error) {
	return scanKey(p.pool.QueryRow(ctx, `
		INSERT INTO api_keys (service_account_id, name, key_hash, last_chars, scopes, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+keyCols,
		k.ServiceAccountID, k.Name, hash, k.LastChars, k.Scopes, k.CreatedBy, k.ExpiresAt))
}

// ListAPIKeys returns a service account's keys, newest first. accountID 0
// lists every key.
func (p *PG) ListAPIKeys(ctx context.Context, accountID int64) ([]model.APIKey, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+keyCols+` FROM api_keys
		WHERE $1 = 0 OR service_account_id = $1 ORDER BY id DESC`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIKey{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeleteAPIKey revokes one key of the service account.
func (p *PG) DeleteAPIKey(ctx context.Context, accountID, id int64) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1 AND service_account_id = $2`, id, accountID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// LookupAPIKey finds an unexpired key by hash and stamps last_used_at.
func (p *PG) LookupAPIKey(ctx context.Context, hash string) (model.APIKey, error) {
	return scanKey(p.pool.QueryRow(ctx, `
		UPDATE api_keys SET last_used_at = now()
		WHERE key_hash = $1 AND expires_at > now() RETURNING `+keyCols, hash))
}
