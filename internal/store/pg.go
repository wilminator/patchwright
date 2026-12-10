package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PG is the Postgres implementation of Store.
//
// It holds a pgxpool.Pool rather than a single connection so that the HTTP
// server, River workers and other packages can all share one bounded set of
// connections (see Pool).
type PG struct {
	pool *pgxpool.Pool
}

// Compile-time proof that *PG satisfies the Store contract. If a method is
// added to Store and not implemented here, the build fails on this line.
var _ Store = (*PG)(nil)

// Open connects to Postgres and verifies the connection with a ping.
// It does not run migrations; call Migrate for that.
func Open(ctx context.Context, url string) (*PG, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("store: parse database url: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return &PG{pool: pool}, nil
}

// Pool exposes the underlying pool so River and other packages (catalog,
// deploy, snapshot) can reuse the same connections and, where useful, run
// their writes in the same transaction as ours.
func (p *PG) Pool() *pgxpool.Pool { return p.pool }

// Close releases all pooled connections.
func (p *PG) Close() { p.pool.Close() }

// Postgres SQLSTATE codes we translate into sentinel errors.
const (
	pgUniqueViolation     = "23505"
	pgForeignKeyViolation = "23503"
)

// mapErr turns driver errors into the package's sentinel errors so callers
// never need to import pgx to understand a failure:
//
//   - no rows                -> ErrNotFound
//   - unique violation       -> ErrConflict (e.g. duplicate name)
//   - foreign key violation  -> ErrConflict (e.g. credential still in use)
//
// The original error is kept in the chain (Go 1.20 multi-%w) so logs still
// show the constraint name.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case pgUniqueViolation, pgForeignKeyViolation:
			return fmt.Errorf("%w: %w", ErrConflict, err)
		}
	}
	return err
}

// isFKViolation reports whether err is a foreign key violation. A few
// methods prefer ErrNotFound for "the thing you referenced does not exist".
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation
}

// inTx runs fn in a transaction, committing on success and rolling back on
// error or panic. Rollback after a successful Commit is a harmless no-op.
func (p *PG) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// expectOne converts "UPDATE/DELETE touched zero rows" into ErrNotFound.
func expectOne(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Cursor pagination.
//
// Lists are ordered by id descending (newest first). A cursor is the id of
// the last row on the previous page; the next page is "id < cursor". This is
// stable under concurrent inserts, unlike OFFSET, and uses the primary key
// index. We base64 the id so clients treat it as opaque and we stay free to
// change its contents later.

const maxPageSize = 1000

func encodeCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(id, 10)))
}

// decodeCursor returns 0 for an empty cursor (meaning "first page").
func decodeCursor(c string) (int64, error) {
	if c == "" {
		return 0, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, fmt.Errorf("store: invalid cursor")
	}
	id, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("store: invalid cursor")
	}
	return id, nil
}

func pageSize(limit, def int) int {
	if limit <= 0 {
		return def
	}
	if limit > maxPageSize {
		return maxPageSize
	}
	return limit
}

// jsonArg converts an optional JSON document into a query argument: empty
// means SQL NULL rather than an invalid empty jsonb value.
func jsonArg(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

// strSlice makes sure we never write NULL into a NOT NULL text[] column and
// never return a nil slice (which would encode as JSON null, not []).
func strSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
