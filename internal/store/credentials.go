package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/wilminator/patchwright/internal/model"
)

// Credential reads never select ciphertext/wrapped_key: metadata and
// secret material travel on separate paths so a careless API handler
// cannot leak a secret by serializing a Credential.
const credentialCols = `id, name, account_type, username, ssh_auth, windows_auth, sudo, sudo_password, ssh_username, created_by, created_at, updated_at`

func scanCredential(row pgx.Row) (model.Credential, error) {
	var c model.Credential
	err := row.Scan(&c.ID, &c.Name, &c.AccountType, &c.Username, &c.SSHAuth, &c.WindowsAuth, &c.Sudo, &c.SudoPassword, &c.SSHUsername, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	c.Derive()
	return c, mapErr(err)
}

// ListCredentials returns credential metadata ordered by name.
func (p *PG) ListCredentials(ctx context.Context) ([]model.Credential, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+credentialCols+` FROM credentials ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Credential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCredential returns credential metadata, or ErrNotFound.
func (p *PG) GetCredential(ctx context.Context, id int64) (model.Credential, error) {
	return scanCredential(p.pool.QueryRow(ctx, `SELECT `+credentialCols+` FROM credentials WHERE id = $1`, id))
}

// GetCredentialSecret returns the encrypted secret for the vault to open.
// Only workers should call this, at job time.
func (p *PG) GetCredentialSecret(ctx context.Context, id int64) (ciphertext, wrappedKey []byte, err error) {
	err = p.pool.QueryRow(ctx, `SELECT ciphertext, wrapped_key FROM credentials WHERE id = $1`, id).
		Scan(&ciphertext, &wrappedKey)
	return ciphertext, wrappedKey, mapErr(err)
}

// CreateCredential stores metadata plus the vault's encrypted output.
// Duplicate names return ErrConflict.
func (p *PG) CreateCredential(ctx context.Context, c model.Credential, ciphertext, wrappedKey []byte) (model.Credential, error) {
	c.ApplyDefaults()
	return scanCredential(p.pool.QueryRow(ctx, `
		INSERT INTO credentials (name, account_type, username, ssh_auth, windows_auth, sudo, sudo_password, ssh_username, ciphertext, wrapped_key, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING `+credentialCols,
		c.Name, c.AccountType, c.Username, c.SSHAuth, c.WindowsAuth, c.Sudo, c.SudoPassword, c.SSHUsername, ciphertext, wrappedKey, c.CreatedBy))
}

// UpdateCredential replaces the credential's settings. The secret is
// changed separately with UpdateCredentialSecret.
func (p *PG) UpdateCredential(ctx context.Context, c model.Credential) (model.Credential, error) {
	c.ApplyDefaults()
	return scanCredential(p.pool.QueryRow(ctx, `
		UPDATE credentials SET name = $2, account_type = $3, username = $4, ssh_auth = $5, windows_auth = $6, sudo = $7, sudo_password = $8, ssh_username = $9, updated_at = now()
		WHERE id = $1
		RETURNING `+credentialCols,
		c.ID, c.Name, c.AccountType, c.Username, c.SSHAuth, c.WindowsAuth, c.Sudo, c.SudoPassword, c.SSHUsername))
}

// UpdateCredentialSecret replaces the encrypted secret (secrets are
// write-only: they can be replaced, never read back through the API).
func (p *PG) UpdateCredentialSecret(ctx context.Context, id int64, ciphertext, wrappedKey []byte) error {
	return expectOne(p.pool.Exec(ctx, `
		UPDATE credentials SET ciphertext = $2, wrapped_key = $3, updated_at = now()
		WHERE id = $1`, id, ciphertext, wrappedKey))
}

// DeleteCredential removes a credential. If a server or a gMSA profile
// still references it, the ON DELETE RESTRICT foreign key fires and we
// return an ErrConflict that names the kind of user.
func (p *PG) DeleteCredential(ctx context.Context, id int64) error {
	err := expectOne(p.pool.Exec(ctx, `DELETE FROM credentials WHERE id = $1`, id))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
		user := pgErr.TableName
		switch user {
		case "servers":
			user = "a server"
		case "gmsa_accounts":
			user = "a gMSA profile"
		}
		return fmt.Errorf("%w: %s still uses this credential", ErrConflict, user)
	}
	return err
}
