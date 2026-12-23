package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/search"
)

// dynamicLock serialises refreshes so two transactions never fight over the
// same group_servers rows.
const dynamicLock = 7160001

// ValidateRule checks a dynamic group's rule: it must parse, and it must not
// use group: (a rule that reads group membership could depend on itself).
func ValidateRule(rule string) error {
	n, err := search.Parse(rule)
	if err != nil {
		return err
	}
	if n == nil {
		return &search.Error{Msg: "search: a rule cannot be empty"}
	}
	if usesGroup(n) {
		return &search.Error{Msg: "search: a group rule cannot use group:"}
	}
	return nil
}

func usesGroup(n search.Node) bool {
	switch v := n.(type) {
	case search.And:
		for _, k := range v.Kids {
			if usesGroup(k) {
				return true
			}
		}
	case search.Or:
		for _, k := range v.Kids {
			if usesGroup(k) {
				return true
			}
		}
	case search.Not:
		return usesGroup(v.Kid)
	case search.Term:
		return v.Field == "group"
	}
	return false
}

// RefreshDynamicGroups recomputes the members of every dynamic group.
// Called when groups are read, when servers change and once a minute.
func (p *PG) RefreshDynamicGroups(ctx context.Context) error {
	return p.inTx(ctx, func(tx pgx.Tx) error { return refreshDynamicGroups(ctx, tx) })
}

func refreshDynamicGroups(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, dynamicLock); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id, rule FROM groups WHERE rule IS NOT NULL`)
	if err != nil {
		return err
	}
	type dyn struct {
		id   int64
		rule string
	}
	var groups []dyn
	for rows.Next() {
		var d dyn
		if err := rows.Scan(&d.id, &d.rule); err != nil {
			rows.Close()
			return err
		}
		groups = append(groups, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range groups {
		n, err := search.Parse(d.rule)
		if err != nil || n == nil || usesGroup(n) {
			continue // keep the last good membership; the rule is shown as invalid
		}
		var args []any
		arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
		cond := search.Compile(n, arg)
		ids := arg(d.id)
		if _, err := tx.Exec(ctx, `
			WITH hit AS (SELECT s.id FROM servers s WHERE `+cond+`),
			gone AS (DELETE FROM group_servers WHERE group_id = `+ids+`
			         AND server_id NOT IN (SELECT id FROM hit))
			INSERT INTO group_servers (group_id, server_id)
			SELECT `+ids+`::bigint, id FROM hit ON CONFLICT DO NOTHING`, args...); err != nil {
			return err
		}
	}
	return nil
}
