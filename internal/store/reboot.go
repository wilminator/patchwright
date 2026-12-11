package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

const depCols = `COALESCE(before_server_id, 0), COALESCE(after_server_id, 0),
	COALESCE(before_group_id, 0), COALESCE(after_group_id, 0)`

func nullID(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

func scanDeps(rows pgx.Rows) ([]model.RebootDependency, error) {
	defer rows.Close()
	out := []model.RebootDependency{}
	for rows.Next() {
		var d model.RebootDependency
		if err := rows.Scan(&d.BeforeServerID, &d.AfterServerID, &d.BeforeGroupID, &d.AfterGroupID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListRebootDependencies returns all rules (server and group ends), or
// only rules touching serverID when it is non-nil: directly, or through a
// group the server is a member of.
func (p *PG) ListRebootDependencies(ctx context.Context, serverID *int64) ([]model.RebootDependency, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT `+depCols+` FROM reboot_dependencies rd
		WHERE $1::bigint IS NULL
		   OR before_server_id = $1 OR after_server_id = $1
		   OR before_group_id IN (SELECT group_id FROM group_servers WHERE server_id = $1)
		   OR after_group_id  IN (SELECT group_id FROM group_servers WHERE server_id = $1)
		ORDER BY before_group_id NULLS FIRST, before_server_id, after_group_id NULLS FIRST, after_server_id`, serverID)
	if err != nil {
		return nil, err
	}
	return scanDeps(rows)
}

// AddRebootDependency adds a rule, keeping the expanded server graph a DAG
// so the deployment planner can always order it.
//
// With group ends, "would this create a cycle?" depends on group
// membership, so instead of a recursive CTE over one table we load the
// rules and memberships, expand them the same way the planner does
// (model.ExpandRebootDependencies) and check reachability in Go. The graph
// is small (one row per rule plus one per member of a group that is used
// as an end), so this stays cheap at a few thousand servers.
//
// Concurrency: two inserts could each pass the check and together form a
// cycle, so writers take a SHARE ROW EXCLUSIVE lock on the table (it
// conflicts with itself; plain reads carry on). Group membership edits do
// not take this lock, so a membership change can still close a loop; the
// planner refuses such a plan with 409 and the graph view marks it.
//
// Errors: ErrConflict for a self-edge, a cycle or a duplicate rule;
// ErrNotFound if a server or group does not exist. An end that is not
// exactly one server or group is also ErrConflict (the API checks first).
func (p *PG) AddRebootDependency(ctx context.Context, d model.RebootDependency) error {
	if !d.Valid() {
		return fmt.Errorf("%w: each end must be exactly one server or one group", ErrConflict)
	}
	if (d.BeforeServerID != 0 && d.BeforeServerID == d.AfterServerID) ||
		(d.BeforeGroupID != 0 && d.BeforeGroupID == d.AfterGroupID) {
		return fmt.Errorf("%w: a server or group cannot depend on itself", ErrConflict)
	}
	return p.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE reboot_dependencies IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+depCols+` FROM reboot_dependencies`)
		if err != nil {
			return err
		}
		deps, err := scanDeps(rows)
		if err != nil {
			return err
		}
		members := map[int64][]int64{}
		mrows, err := tx.Query(ctx, `SELECT group_id, server_id FROM group_servers ORDER BY group_id, server_id`)
		if err != nil {
			return err
		}
		for mrows.Next() {
			var g, s int64
			if err := mrows.Scan(&g, &s); err != nil {
				mrows.Close()
				return err
			}
			members[g] = append(members[g], s)
		}
		mrows.Close()
		if err := mrows.Err(); err != nil {
			return err
		}
		if createsCycle(append(deps, d), members) {
			return fmt.Errorf("%w: dependency would create a cycle", ErrConflict)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO reboot_dependencies (before_server_id, after_server_id, before_group_id, after_group_id)
			VALUES ($1, $2, $3, $4)`,
			nullID(d.BeforeServerID), nullID(d.AfterServerID), nullID(d.BeforeGroupID), nullID(d.AfterGroupID))
		if isFKViolation(err) {
			return fmt.Errorf("%w: unknown server or group", ErrNotFound)
		}
		return mapErr(err)
	})
}

// createsCycle reports whether the expanded graph has a cycle (iterative
// three-color DFS).
func createsCycle(deps []model.RebootDependency, members map[int64][]int64) bool {
	adj := map[int64][]int64{}
	for _, e := range model.ExpandRebootDependencies(deps, members) {
		if e.BeforeServerID == e.AfterServerID {
			return true
		}
		adj[e.BeforeServerID] = append(adj[e.BeforeServerID], e.AfterServerID)
	}
	const (
		white = iota
		grey
		black
	)
	color := map[int64]int{}
	for start := range adj {
		if color[start] != white {
			continue
		}
		type frame struct {
			n int64
			i int
		}
		stack := []frame{{start, 0}}
		color[start] = grey
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			if f.i < len(adj[f.n]) {
				next := adj[f.n][f.i]
				f.i++
				switch color[next] {
				case grey:
					return true
				case white:
					color[next] = grey
					stack = append(stack, frame{next, 0})
				}
				continue
			}
			color[f.n] = black
			stack = stack[:len(stack)-1]
		}
	}
	return false
}

// DeleteRebootDependency removes one rule (matched on all four ends), or
// returns ErrNotFound.
func (p *PG) DeleteRebootDependency(ctx context.Context, d model.RebootDependency) error {
	return expectOne(p.pool.Exec(ctx, `
		DELETE FROM reboot_dependencies
		WHERE before_server_id IS NOT DISTINCT FROM $1 AND after_server_id IS NOT DISTINCT FROM $2
		  AND before_group_id IS NOT DISTINCT FROM $3 AND after_group_id IS NOT DISTINCT FROM $4`,
		nullID(d.BeforeServerID), nullID(d.AfterServerID), nullID(d.BeforeGroupID), nullID(d.AfterGroupID)))
}
