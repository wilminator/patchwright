package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

// dbtx is what both *pgxpool.Pool and pgx.Tx offer; helpers that take it
// work the same inside and outside a transaction.
type dbtx interface {
	querier
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// COALESCE(subject, ”) maps the NULL subject of local users back to "".
const userCols = `id, username, display_name, email, source, COALESCE(subject, ''), disabled,
	last_login_at, created_at`

func scanUser(row pgx.Row, extra ...any) (model.User, error) {
	var u model.User
	dest := append([]any{&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Source, &u.Subject,
		&u.Disabled, &u.LastLoginAt, &u.CreatedAt}, extra...)
	err := row.Scan(dest...)
	return u, mapErr(err)
}

// fillRoles loads global and group-scoped roles for the given users in two
// queries total (not two per user), then attaches them in place.
func fillRoles(ctx context.Context, q dbtx, users []model.User) error {
	if len(users) == 0 {
		return nil
	}
	ids := make([]int64, len(users))
	idx := make(map[int64]int, len(users))
	for i := range users {
		ids[i] = users[i].ID
		idx[users[i].ID] = i
		users[i].Roles = []model.Role{}
		users[i].GroupRoles = []model.RoleBinding{}
	}

	rows, err := q.Query(ctx, `
		SELECT user_id, role FROM user_roles WHERE user_id = ANY($1)
		ORDER BY user_id, role`, ids)
	if err != nil {
		return err
	}
	for rows.Next() {
		var (
			uid  int64
			role model.Role
		)
		if err := rows.Scan(&uid, &role); err != nil {
			rows.Close()
			return err
		}
		users[idx[uid]].Roles = append(users[idx[uid]].Roles, role)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = q.Query(ctx, `
		SELECT user_id, group_id, role FROM user_group_roles WHERE user_id = ANY($1)
		ORDER BY user_id, group_id, role`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			uid, gid int64
			role     model.Role
		)
		if err := rows.Scan(&uid, &gid, &role); err != nil {
			return err
		}
		users[idx[uid]].GroupRoles = append(users[idx[uid]].GroupRoles, model.RoleBinding{Role: role, GroupID: &gid})
	}
	return rows.Err()
}

// getUserWhere reads one user selected by cond (a SQL fragment using $1..)
// and fills its roles.
func (p *PG) getUserWhere(ctx context.Context, q dbtx, cond string, args ...any) (model.User, error) {
	u, err := scanUser(q.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE `+cond, args...))
	if err != nil {
		return u, err
	}
	us := []model.User{u}
	if err := fillRoles(ctx, q, us); err != nil {
		return u, err
	}
	return us[0], nil
}

// CountUsers is used at start-up to decide whether to bootstrap an admin.
func (p *PG) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// ListUsers returns all users ordered by username, with roles filled.
func (p *PG) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	out := []model.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, fillRoles(ctx, p.pool, out)
}

// GetUser returns one user with roles, or ErrNotFound.
func (p *PG) GetUser(ctx context.Context, id int64) (model.User, error) {
	return p.getUserWhere(ctx, p.pool, `id = $1`, id)
}

// GetUserByUsername is the local-login lookup. It also returns the password
// hash ("" for SSO users, who have none), which is deliberately not a
// field of model.User so it can never be serialized by accident.
func (p *PG) GetUserByUsername(ctx context.Context, username string) (model.User, string, error) {
	var hash string
	u, err := scanUser(p.pool.QueryRow(ctx,
		`SELECT `+userCols+`, COALESCE(password_hash, '') FROM users WHERE username = $1`, username), &hash)
	if err != nil {
		return u, "", err
	}
	us := []model.User{u}
	if err := fillRoles(ctx, p.pool, us); err != nil {
		return u, "", err
	}
	return us[0], hash, nil
}

// GetUserBySubject is the SSO lookup: (source, IdP subject) identifies a
// user even if their username or email changes at the IdP.
func (p *PG) GetUserBySubject(ctx context.Context, source, subject string) (model.User, error) {
	return p.getUserWhere(ctx, p.pool, `source = $1 AND subject = $2`, source, subject)
}

// CreateUser inserts a user with its global roles and group roles.
// passwordHash "" stores NULL (SSO users). Source defaults to "local".
// Duplicate username or (source, subject) returns ErrConflict.
func (p *PG) CreateUser(ctx context.Context, u model.User, passwordHash string) (model.User, error) {
	if u.Source == "" {
		u.Source = "local"
	}
	var out model.User
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `
			INSERT INTO users (username, display_name, email, source, subject, password_hash, disabled)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, ''), $7)
			RETURNING id`,
			u.Username, u.DisplayName, u.Email, u.Source, u.Subject, passwordHash, u.Disabled).Scan(&id)
		if err != nil {
			return mapErr(err)
		}
		if err := setUserRoles(ctx, tx, id, u.Roles); err != nil {
			return err
		}
		if err := setUserGroupRoles(ctx, tx, id, u.GroupRoles); err != nil {
			return err
		}
		out, err = p.getUserWhere(ctx, tx, `id = $1`, id)
		return err
	})
	return out, err
}

// UpdateUser replaces display name, email, disabled and the global roles.
// Group roles are managed by SetUserGroupRoles; username, source and
// subject never change.
func (p *PG) UpdateUser(ctx context.Context, u model.User) (model.User, error) {
	var out model.User
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		err := expectOne(tx.Exec(ctx, `
			UPDATE users SET display_name = $2, email = $3, disabled = $4 WHERE id = $1`,
			u.ID, u.DisplayName, u.Email, u.Disabled))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id = $1`, u.ID); err != nil {
			return err
		}
		if err := setUserRoles(ctx, tx, u.ID, u.Roles); err != nil {
			return err
		}
		out, err = p.getUserWhere(ctx, tx, `id = $1`, u.ID)
		return err
	})
	return out, err
}

func setUserRoles(ctx context.Context, tx pgx.Tx, userID int64, roles []model.Role) error {
	if len(roles) == 0 {
		return nil
	}
	rs := make([]string, len(roles))
	for i, r := range roles {
		rs[i] = string(r)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO user_roles (user_id, role)
		SELECT DISTINCT $1::bigint, r FROM unnest($2::text[]) AS r`, userID, rs)
	return mapErr(err)
}

func setUserGroupRoles(ctx context.Context, tx pgx.Tx, userID int64, b []model.RoleBinding) error {
	for _, rb := range b {
		if rb.GroupID == nil {
			return fmt.Errorf("store: group role binding %q has no group; use User.Roles for global roles", rb.Role)
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO user_group_roles (user_id, group_id, role) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, userID, *rb.GroupID, string(rb.Role))
		if isFKViolation(err) {
			return fmt.Errorf("%w: unknown user or group", ErrNotFound)
		}
		if err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// SetUserGroupRoles replaces all of a user's group-scoped roles. Every
// binding must name a group. Unknown user or group returns ErrNotFound.
func (p *PG) SetUserGroupRoles(ctx context.Context, userID int64, b []model.RoleBinding) error {
	return p.inTx(ctx, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1`, userID).Scan(&one); err != nil {
			return mapErr(err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_group_roles WHERE user_id = $1`, userID); err != nil {
			return err
		}
		return setUserGroupRoles(ctx, tx, userID, b)
	})
}

// SetPassword replaces a local user's password hash.
func (p *PG) SetPassword(ctx context.Context, userID int64, passwordHash string) error {
	return expectOne(p.pool.Exec(ctx,
		`UPDATE users SET password_hash = NULLIF($2, '') WHERE id = $1`, userID, passwordHash))
}

// DeleteUser removes a user; roles and sessions go with it (cascade).
func (p *PG) DeleteUser(ctx context.Context, id int64) error {
	return expectOne(p.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id))
}

// TouchLogin records a successful login time.
func (p *PG) TouchLogin(ctx context.Context, userID int64) error {
	return expectOne(p.pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, userID))
}

// ListRoleMappings returns IdP claim -> role mappings in id order.
func (p *PG) ListRoleMappings(ctx context.Context) ([]model.RoleMapping, error) {
	return listRoleMappings(ctx, p.pool)
}

func listRoleMappings(ctx context.Context, q dbtx) ([]model.RoleMapping, error) {
	rows, err := q.Query(ctx, `SELECT id, provider, claim_value, role, scope FROM role_mappings ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.RoleMapping{}
	for rows.Next() {
		var m model.RoleMapping
		if err := rows.Scan(&m.ID, &m.Provider, &m.ClaimValue, &m.Role, &m.Scope); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ReplaceRoleMappings swaps the whole mapping table in one transaction
// (the API is PUT-the-full-list) and returns the stored rows with new ids.
func (p *PG) ReplaceRoleMappings(ctx context.Context, m []model.RoleMapping) ([]model.RoleMapping, error) {
	var out []model.RoleMapping
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM role_mappings`); err != nil {
			return err
		}
		for _, rm := range m {
			if _, err := tx.Exec(ctx, `
				INSERT INTO role_mappings (provider, claim_value, role, scope) VALUES ($1, $2, $3, $4)`,
				rm.Provider, rm.ClaimValue, string(rm.Role), rm.Scope); err != nil {
				return mapErr(err)
			}
		}
		var err error
		out, err = listRoleMappings(ctx, tx)
		return err
	})
	return out, err
}

// CreateSession stores a session. s.ID is already a SHA-256 hex digest
// computed by internal/auth; we store it as given.
func (p *PG) CreateSession(ctx context.Context, s Session) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO sessions (id, user_id, expires_at) VALUES ($1, $2, $3)`,
		s.ID, s.UserID, time.Unix(s.ExpiresAt, 0))
	if isFKViolation(err) {
		return fmt.Errorf("%w: unknown user", ErrNotFound)
	}
	return mapErr(err)
}

// GetSession returns a live session. An expired session is reported as
// ErrNotFound even before DeleteExpiredSessions removes it, so callers
// cannot forget the expiry check.
func (p *PG) GetSession(ctx context.Context, id string) (Session, error) {
	var (
		s   Session
		exp time.Time
	)
	err := p.pool.QueryRow(ctx, `
		SELECT id, user_id, expires_at FROM sessions WHERE id = $1 AND expires_at > now()`, id).
		Scan(&s.ID, &s.UserID, &exp)
	if err != nil {
		return Session{}, mapErr(err)
	}
	s.ExpiresAt = exp.Unix()
	return s, nil
}

// DeleteSession logs a session out. Deleting a missing session is not an
// error: logout should always succeed.
func (p *PG) DeleteSession(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, id)
	return err
}

// DeleteExpiredSessions is housekeeping, run periodically.
func (p *PG) DeleteExpiredSessions(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	return err
}

// DeleteUserSessions ends every login of a user: browser sessions and
// command-line token sessions. Used when their password changes.
func (p *PG) DeleteUserSessions(ctx context.Context, userID int64) error {
	if _, err := p.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM cli_sessions WHERE user_id = $1`, userID)
	return err
}
