package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// Audit appends one entry. A zero At means "now" (database clock, so all
// replicas agree on ordering). The table rejects UPDATE and DELETE.
func (p *PG) Audit(ctx context.Context, e model.AuditEntry) error {
	var at any
	if !e.At.IsZero() {
		at = e.At
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO audit_log (at, actor, action, target, details)
		VALUES (COALESCE($1::timestamptz, now()), $2, $3, $4, $5)`,
		at, e.Actor, e.Action, e.Target, jsonArg(e.Details))
	return mapErr(err)
}

// ListAudit returns entries newest first, filtered by exact actor and/or
// target. nextCursor is "" on the last page.
func (p *PG) ListAudit(ctx context.Context, f AuditFilter) ([]model.AuditEntry, string, error) {
	after, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageSize(f.Limit, 100)
	var (
		where []string
		args  []any
	)
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if after > 0 {
		where = append(where, "id < "+arg(after))
	}
	if f.Actor != "" {
		where = append(where, "actor = "+arg(f.Actor))
	}
	if f.Target != "" {
		where = append(where, "target = "+arg(f.Target))
	}
	q := `SELECT id, at, actor, action, target, details FROM audit_log`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT " + arg(limit+1)

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []model.AuditEntry{}
	for rows.Next() {
		var (
			e       model.AuditEntry
			details []byte
			at      time.Time
		)
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Target, &details); err != nil {
			return nil, "", err
		}
		e.At, e.Details = at, details
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(out[limit-1].ID)
	}
	return out, next, nil
}
