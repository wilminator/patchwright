package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

const groupCols = `g.id, g.name, g.description,
	COALESCE((SELECT array_agg(gs.server_id ORDER BY gs.server_id)
	          FROM group_servers gs WHERE gs.group_id = g.id), '{}'),
	g.rule, g.default_credential_id, g.ha_cluster, g.redundancy, g.settle_seconds, g.drain_script_id, g.validation_script_id, g.resume_script_id,
	g.created_at`

func scanGroup(row pgx.Row) (model.Group, error) {
	var g model.Group
	err := row.Scan(&g.ID, &g.Name, &g.Description, &g.ServerIDs,
		&g.Rule, &g.DefaultCredentialID, &g.HACluster, &g.Redundancy, &g.SettleSeconds, &g.DrainScriptID, &g.ValidationScriptID, &g.ResumeScriptID, &g.CreatedAt)
	return g, mapErr(err)
}

// ListGroups returns all groups ordered by name, with their server ids.
func (p *PG) ListGroups(ctx context.Context) ([]model.Group, error) {
	if err := p.RefreshDynamicGroups(ctx); err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT `+groupCols+` FROM groups g ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetGroup returns one group, or ErrNotFound.
func (p *PG) GetGroup(ctx context.Context, id int64) (model.Group, error) {
	if err := p.RefreshDynamicGroups(ctx); err != nil {
		return model.Group{}, err
	}
	return scanGroup(p.pool.QueryRow(ctx, `SELECT `+groupCols+` FROM groups g WHERE g.id = $1`, id))
}

// CreateGroup inserts a group and its members. Duplicate name returns
// ErrConflict; an unknown server id returns ErrNotFound.
func (p *PG) CreateGroup(ctx context.Context, g model.Group) (model.Group, error) {
	var out model.Group
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		if err := tx.QueryRow(ctx, `
			INSERT INTO groups (name, description, rule, default_credential_id, ha_cluster, redundancy, settle_seconds,
			                    drain_script_id, validation_script_id, resume_script_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			g.Name, g.Description, g.Rule, g.DefaultCredentialID, g.HACluster, redundancy(g), settle(g),
			g.DrainScriptID, g.ValidationScriptID, g.ResumeScriptID).Scan(&id); err != nil {
			if isFKViolation(err) {
				return fmt.Errorf("%w: unknown credential", ErrNotFound)
			}
			return mapErr(err)
		}
		if g.Rule == nil {
			if err := setGroupServers(ctx, tx, id, g.ServerIDs); err != nil {
				return err
			}
		} else if err := refreshDynamicGroups(ctx, tx); err != nil {
			return err
		}
		var err error
		out, err = scanGroup(tx.QueryRow(ctx, `SELECT `+groupCols+` FROM groups g WHERE g.id = $1`, id))
		return err
	})
	return out, err
}

// UpdateGroup replaces name, description and the full member list.
func (p *PG) UpdateGroup(ctx context.Context, g model.Group) (model.Group, error) {
	var out model.Group
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		if err := expectOne(tx.Exec(ctx,
			`UPDATE groups SET name = $2, description = $3, rule = $4, default_credential_id = $5, ha_cluster = $6,
			        redundancy = $7, settle_seconds = $8, drain_script_id = $9, validation_script_id = $10, resume_script_id = $11 WHERE id = $1`,
			g.ID, g.Name, g.Description, g.Rule, g.DefaultCredentialID, g.HACluster, redundancy(g), settle(g),
			g.DrainScriptID, g.ValidationScriptID, g.ResumeScriptID)); err != nil {
			if isFKViolation(err) {
				return fmt.Errorf("%w: unknown credential", ErrNotFound)
			}
			return err
		}
		if g.Rule == nil {
			if _, err := tx.Exec(ctx, `DELETE FROM group_servers WHERE group_id = $1`, g.ID); err != nil {
				return err
			}
			if err := setGroupServers(ctx, tx, g.ID, g.ServerIDs); err != nil {
				return err
			}
		} else if err := refreshDynamicGroups(ctx, tx); err != nil {
			return err
		}
		var err error
		out, err = scanGroup(tx.QueryRow(ctx, `SELECT `+groupCols+` FROM groups g WHERE g.id = $1`, g.ID))
		return err
	})
	return out, err
}

func setGroupServers(ctx context.Context, tx pgx.Tx, groupID int64, serverIDs []int64) error {
	if len(serverIDs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO group_servers (group_id, server_id)
		SELECT DISTINCT $1::bigint, s FROM unnest($2::bigint[]) AS s`, groupID, serverIDs)
	if isFKViolation(err) {
		return fmt.Errorf("%w: unknown server", ErrNotFound)
	}
	return mapErr(err)
}

// DeleteGroup removes a group; memberships and group-scoped role bindings
// go with it (cascade), so users lose access granted through the group.
func (p *PG) DeleteGroup(ctx context.Context, id int64) error {
	return expectOne(p.pool.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id))
}

// redundancy normalizes the rule ("" = N+1). The API validates it first;
// an unparsable value here falls back to the safe default.
func redundancy(g model.Group) string {
	r, err := model.ParseRedundancy(g.Redundancy)
	if err != nil {
		return model.DefaultRedundancy
	}
	return r.Text
}

// settle defaults an unset (0) settle time to 5 minutes for HA clusters.
// Use 1 second or more to shorten it; 0 means "default".
func settle(g model.Group) int {
	if g.SettleSeconds <= 0 {
		return 300
	}
	return g.SettleSeconds
}
