package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
	"github.com/pressly/goose/v3/lock"
)

// migrations holds this package's schema, compiled into the binary so a
// container needs no SQL files on disk.
//
//go:embed migrations/*.sql
var migrations embed.FS

// coreVersionTable is the goose bookkeeping table for internal/store.
const coreVersionTable = "goose_db_version"

// migrationLockID is the Postgres advisory lock goose takes while
// migrating. Every package uses the same lock on purpose: when several
// replicas start at once, all migrations run one at a time.
const migrationLockID int64 = 0x70617463687772 // "patchwr"

// Migrate applies this package's migrations (versions 00001..00099).
// It is safe to call on every start-up and from several replicas at once.
func (p *PG) Migrate(ctx context.Context) error {
	return RunGooseMigrations(ctx, p.pool, migrations, "migrations", coreVersionTable)
}

// RunGooseMigrations applies the goose SQL migrations found in dir inside
// fsys, recording progress in its own version table.
//
// Why a table per package? goose assumes one linear version history per
// table. Packages like catalog (00100+), deploy (00200+) and snapshot
// (00300+) ship their migrations independently; giving each a separate
// table means one package adding a migration never looks "out of order"
// to another.
//
// goose works on database/sql, so we wrap the shared pgx pool with
// stdlib.OpenDBFromPool; closing that wrapper does not close the pool.
func RunGooseMigrations(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, dir string, table string) error {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		return fmt.Errorf("migrations %s: %w", table, err)
	}
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()

	st, err := database.NewStore(database.DialectPostgres, table)
	if err != nil {
		return fmt.Errorf("migrations %s: %w", table, err)
	}
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(migrationLockID))
	if err != nil {
		return fmt.Errorf("migrations %s: %w", table, err)
	}
	prov, err := goose.NewProvider("", db, sub,
		goose.WithStore(st),
		goose.WithSessionLocker(locker),
		// Ignore Go migrations registered globally by other packages;
		// each call applies only the SQL files it was handed.
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return fmt.Errorf("migrations %s: %w", table, err)
	}
	if _, err := prov.Up(ctx); err != nil {
		return fmt.Errorf("migrations %s: %w", table, err)
	}
	return nil
}
