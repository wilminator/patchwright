package gmsa

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/store"
)

// Migrations holds this package's goose migrations (00600+). They run after
// the core migrations (they reference servers and credentials).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_gmsa_version"

// Member is one computer account Patchwright added to a hosts group.
type Member struct {
	GMSAID     int64     `json:"gmsa_id"`
	ComputerDN string    `json:"computer_dn"`
	ServerID   *int64    `json:"server_id"`
	AddedBy    string    `json:"added_by"`
	AddedAt    time.Time `json:"added_at"`
}

// Store persists gMSA profiles and memberships.
type Store interface {
	ListAccounts(ctx context.Context) ([]Account, error)
	GetAccount(ctx context.Context, id int64) (Account, error)
	CreateAccount(ctx context.Context, a Account) (Account, error)
	SaveAccount(ctx context.Context, a Account) (Account, error)
	DeleteAccount(ctx context.Context, id int64) error
	ListMembers(ctx context.Context, gmsaID int64) ([]Member, error)
	MembersForServer(ctx context.Context, serverID int64) ([]Member, error)
	PutMember(ctx context.Context, m Member) error
	DeleteMember(ctx context.Context, gmsaID int64, computerDN string) error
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
	if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "23503") {
		return errors.Join(store.ErrConflict, err)
	}
	return err
}

const accountCols = `id, name, credential_id, state, data, created_at, updated_at`

func scanAccount(row pgx.Row) (Account, error) {
	var a Account
	var data []byte
	var id, cred int64
	var name, state string
	var created, updated time.Time
	if err := row.Scan(&id, &name, &cred, &state, &data, &created, &updated); err != nil {
		return a, mapErr(err)
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return a, err
	}
	a.ID, a.Name, a.CredentialID, a.State, a.CreatedAt, a.UpdatedAt = id, name, cred, state, created, updated
	return a, nil
}

func dataJSON(a Account) []byte {
	a.ID, a.CreatedAt, a.UpdatedAt = 0, time.Time{}, time.Time{}
	b, _ := json.Marshal(a)
	return b
}

func (p *PG) ListAccounts(ctx context.Context) ([]Account, error) {
	rows, err := p.DB.Query(ctx, `SELECT `+accountCols+` FROM gmsa_accounts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PG) GetAccount(ctx context.Context, id int64) (Account, error) {
	return scanAccount(p.DB.QueryRow(ctx, `SELECT `+accountCols+` FROM gmsa_accounts WHERE id = $1`, id))
}

func (p *PG) CreateAccount(ctx context.Context, a Account) (Account, error) {
	return scanAccount(p.DB.QueryRow(ctx, `
		INSERT INTO gmsa_accounts (name, credential_id, state, data) VALUES ($1, $2, $3, $4)
		RETURNING `+accountCols, a.Name, a.CredentialID, a.State, dataJSON(a)))
}

func (p *PG) SaveAccount(ctx context.Context, a Account) (Account, error) {
	return scanAccount(p.DB.QueryRow(ctx, `
		UPDATE gmsa_accounts SET name = $2, credential_id = $3, state = $4, data = $5, updated_at = now()
		WHERE id = $1 RETURNING `+accountCols, a.ID, a.Name, a.CredentialID, a.State, dataJSON(a)))
}

func (p *PG) DeleteAccount(ctx context.Context, id int64) error {
	tag, err := p.DB.Exec(ctx, `DELETE FROM gmsa_accounts WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (p *PG) members(ctx context.Context, where string, arg int64) ([]Member, error) {
	rows, err := p.DB.Query(ctx, `SELECT gmsa_id, computer_dn, server_id, added_by, added_at FROM gmsa_members WHERE `+where+` ORDER BY gmsa_id, computer_dn`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.GMSAID, &m.ComputerDN, &m.ServerID, &m.AddedBy, &m.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *PG) ListMembers(ctx context.Context, gmsaID int64) ([]Member, error) {
	return p.members(ctx, "gmsa_id = $1", gmsaID)
}

func (p *PG) MembersForServer(ctx context.Context, serverID int64) ([]Member, error) {
	return p.members(ctx, "server_id = $1", serverID)
}

func (p *PG) PutMember(ctx context.Context, m Member) error {
	_, err := p.DB.Exec(ctx, `
		INSERT INTO gmsa_members (gmsa_id, computer_dn, server_id, added_by) VALUES ($1, $2, $3, $4)
		ON CONFLICT (gmsa_id, computer_dn) DO UPDATE SET server_id = EXCLUDED.server_id`,
		m.GMSAID, m.ComputerDN, m.ServerID, m.AddedBy)
	return mapErr(err)
}

func (p *PG) DeleteMember(ctx context.Context, gmsaID int64, computerDN string) error {
	_, err := p.DB.Exec(ctx, `DELETE FROM gmsa_members WHERE gmsa_id = $1 AND computer_dn = $2`, gmsaID, computerDN)
	return mapErr(err)
}
