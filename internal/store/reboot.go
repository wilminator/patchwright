package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

// ListRebootDependencies returns all edges, or only edges touching
// serverID (on either side) when it is non-nil.
func (p *PG) ListRebootDependencies(ctx context.Context, serverID *int64) ([]model.RebootDependency, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT before_server_id, after_server_id FROM reboot_dependencies
		WHERE $1::bigint IS NULL OR before_server_id = $1 OR after_server_id = $1
		ORDER BY before_server_id, after_server_id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.RebootDependency{}
	for rows.Next() {
		var d model.RebootDependency
		if err := rows.Scan(&d.BeforeServerID, &d.AfterServerID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AddRebootDependency adds the edge Before -> After, keeping the graph a
// DAG so the Phase 2 planner can always topologically sort it.
//
// Adding Before -> After creates a cycle exactly when Before is already
// reachable from After. We walk the graph from After with a recursive CTE
// and refuse the edge if we reach Before.
//
// Two concurrent inserts could each pass the check and together form a
// cycle (A->B and B->A). To prevent that we take a SHARE ROW EXCLUSIVE lock
// on the table: it conflicts with itself, so writers of edges take turns,
// while plain reads (ACCESS SHARE) carry on unblocked.
//
// Errors: ErrConflict for a self-edge, a cycle or a duplicate edge;
// ErrNotFound if either server does not exist.
func (p *PG) AddRebootDependency(ctx context.Context, d model.RebootDependency) error {
	if d.BeforeServerID == d.AfterServerID {
		return fmt.Errorf("%w: a server cannot depend on itself", ErrConflict)
	}
	return p.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE reboot_dependencies IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var cycle bool
		err := tx.QueryRow(ctx, `
			WITH RECURSIVE reach(id) AS (
				SELECT $1::bigint
				UNION
				SELECT rd.after_server_id
				FROM reboot_dependencies rd JOIN reach r ON rd.before_server_id = r.id
			)
			SELECT EXISTS (SELECT 1 FROM reach WHERE id = $2)`,
			d.AfterServerID, d.BeforeServerID).Scan(&cycle)
		if err != nil {
			return err
		}
		if cycle {
			return fmt.Errorf("%w: dependency would create a cycle", ErrConflict)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO reboot_dependencies (before_server_id, after_server_id) VALUES ($1, $2)`,
			d.BeforeServerID, d.AfterServerID)
		if isFKViolation(err) {
			return fmt.Errorf("%w: unknown server", ErrNotFound)
		}
		return mapErr(err)
	})
}

// DeleteRebootDependency removes one edge, or returns ErrNotFound.
func (p *PG) DeleteRebootDependency(ctx context.Context, d model.RebootDependency) error {
	return expectOne(p.pool.Exec(ctx, `
		DELETE FROM reboot_dependencies WHERE before_server_id = $1 AND after_server_id = $2`,
		d.BeforeServerID, d.AfterServerID))
}
