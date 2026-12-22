package store

import (
	"context"
	"time"
)

// SavedSearch is a named Servers search expression.
type SavedSearch struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Query     string    `json:"query"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// ListSavedSearches returns every saved search ordered by name.
func (p *PG) ListSavedSearches(ctx context.Context) ([]SavedSearch, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, name, query, created_by, created_at FROM saved_searches ORDER BY lower(name), id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SavedSearch{}
	for rows.Next() {
		var s SavedSearch
		if err := rows.Scan(&s.ID, &s.Name, &s.Query, &s.CreatedBy, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// CreateSavedSearch stores one; a duplicate name returns ErrConflict.
func (p *PG) CreateSavedSearch(ctx context.Context, s SavedSearch) (SavedSearch, error) {
	err := p.pool.QueryRow(ctx, `INSERT INTO saved_searches (name, query, created_by) VALUES ($1, $2, $3)
		RETURNING id, created_at`, s.Name, s.Query, s.CreatedBy).Scan(&s.ID, &s.CreatedAt)
	return s, mapErr(err)
}

// DeleteSavedSearch removes one, or returns ErrNotFound.
func (p *PG) DeleteSavedSearch(ctx context.Context, id int64) error {
	return expectOne(p.pool.Exec(ctx, `DELETE FROM saved_searches WHERE id = $1`, id))
}
