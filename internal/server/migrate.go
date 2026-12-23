package server

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/agentmgmt"
	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/baseline"
	"github.com/wilminator/patchwright/internal/callback"
	"github.com/wilminator/patchwright/internal/catalog"
	"github.com/wilminator/patchwright/internal/credrotate"
	"github.com/wilminator/patchwright/internal/cveindex"
	"github.com/wilminator/patchwright/internal/deploy"
	"github.com/wilminator/patchwright/internal/directscan"
	"github.com/wilminator/patchwright/internal/discovery"
	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/repoindex"
	"github.com/wilminator/patchwright/internal/settings"
	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
	"github.com/wilminator/patchwright/internal/winupdate"
)

// packageMigrations lists every package that ships its own goose
// migrations, in the order they must run. Each has its own goose version
// table (see store.RunGooseMigrations for why). The numbering ranges
// (00100 catalog, 00200 deploy, ...) only document intent; what really
// matters is this order, because later packages reference earlier tables
// (everything references the core "servers" table, the importer reads
// snapshot providers, ...).
var packageMigrations = []struct {
	name  string
	fsys  fs.FS
	table string
}{
	{"catalog", catalog.Migrations, "goose_catalog_version"},
	{"artifacts", artifacts.Migrations, "goose_artifacts_version"},
	{"deploy", deploy.Migrations, "goose_deploy_version"},
	{"snapshot", snapshot.Migrations, "goose_snapshot_version"},
	{"importer", importer.Migrations, importer.MigrationsTable},
	{"agentmgmt", agentmgmt.Migrations, agentmgmt.MigrationsTable},
	{"gmsa", gmsa.Migrations, gmsa.MigrationsTable},
	// After artifacts: catalog imports reference the artifacts table.
	{"winupdate", winupdate.Migrations, winupdate.MigrationsTable},
	{"settings", settings.Migrations, settings.MigrationsTable},
	{"discovery", discovery.Migrations, discovery.MigrationsTable},
	{"baseline", baseline.Migrations, baseline.MigrationsTable},
	{"callback", callback.Migrations, callback.MigrationsTable},
	{"credrotate", credrotate.Migrations, credrotate.MigrationsTable},
	{"sshca", sshca.Migrations, sshca.MigrationsTable},
	{"repoindex", repoindex.Migrations, repoindex.MigrationsTable},
	{"cveindex", cveindex.Migrations, cveindex.MigrationsTable},
	{"directscan", directscan.Migrations, directscan.MigrationsTable},
}

// Migrate brings the whole database schema up to date: the core store,
// every package, then River's queue tables. It is idempotent, and safe to
// run from several replicas at once (goose and River both lock).
func Migrate(ctx context.Context, st *store.PG) error {
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate core: %w", err)
	}
	for _, m := range packageMigrations {
		if err := store.RunGooseMigrations(ctx, st.Pool(), m.fsys, "migrations", m.table); err != nil {
			return fmt.Errorf("migrate %s: %w", m.name, err)
		}
	}
	if err := jobs.RunMigrations(ctx, st.Pool()); err != nil {
		return fmt.Errorf("migrate river: %w", err)
	}
	return nil
}

// RewrapCount reports what RewrapSecrets did to one table.
type RewrapCount struct {
	Table     string
	Rewrapped int
	Unchanged int
}

// sealedColumns lists every place a vault-wrapped data key is stored.
// Add a row here whenever a new table stores sealed data, or
// `patchwright rewrap-secrets` will leave it behind during a key rotation.
// Importer (AD bind) secrets are core credentials, so they are covered by
// the credentials row.
var sealedColumns = []struct{ table, idCol, keyCol string }{
	{"credentials", "id", "wrapped_key"},
	{"snapshot_providers", "id", "secret_wrapped_key"},
	{"gateway_ca", "id", "key_wrapped"},
	{"ssh_ca_keys", "id", "wrapped_key"},
}

// RewrapSecrets re-wraps every stored data key with the ring's current
// master key. Only the wrapped data key changes: the encrypted secret
// itself is untouched, which is the point of envelope encryption.
//
// Each table is done in one transaction with its rows locked (FOR UPDATE),
// so a concurrent credential update cannot be lost, and a failure (for
// example a row wrapped with a key that is not in the ring) leaves that
// table as it was. Rows already wrapped with the current key are skipped,
// so running it again is harmless.
func RewrapSecrets(ctx context.Context, pool *pgxpool.Pool, ring *vault.KeyRing) ([]RewrapCount, error) {
	var out []RewrapCount
	for _, c := range sealedColumns {
		n, err := rewrapTable(ctx, pool, ring, c.table, c.idCol, c.keyCol)
		if err != nil {
			return out, fmt.Errorf("%s: %w", c.table, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func rewrapTable(ctx context.Context, pool *pgxpool.Pool, ring *vault.KeyRing, table, idCol, keyCol string) (RewrapCount, error) {
	res := RewrapCount{Table: table}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Table and column names come from the constant list above, never
		// from input, so building the SQL with Sprintf is safe.
		rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY %s FOR UPDATE`,
			idCol, keyCol, table, keyCol, idCol))
		if err != nil {
			return err
		}
		type row struct {
			id int64
			wk []byte
		}
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.wk); err != nil {
				rows.Close()
				return err
			}
			todo = append(todo, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range todo {
			nwk, changed, err := ring.Rewrap(ctx, r.wk)
			if err != nil {
				return fmt.Errorf("row %d: %w", r.id, err)
			}
			if !changed {
				res.Unchanged++
				continue
			}
			if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2`, table, keyCol, idCol), nwk, r.id); err != nil {
				return err
			}
			res.Rewrapped++
		}
		return nil
	})
	if err != nil {
		return RewrapCount{Table: table}, err
	}
	return res, nil
}
