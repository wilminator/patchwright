package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/search"
)

// serverCols is shared by every server read so scanServer always sees the
// same column order. group_ids is computed with a correlated subquery so a
// single query returns the server together with its group memberships.
const serverCols = `
	s.id, s.name, s.address, s.port, s.transports, s.credential_id,
	s.host_key_fingerprint, s.host_key_ip, s.host_key_presented,
	s.host_key_presented_ip, s.host_key_mismatch_at,
	s.winrm_https, s.winrm_insecure,
	s.os_family, s.os_id, s.os_version, s.os_name, s.driver, s.tags, s.timezone,
	COALESCE((SELECT array_agg(gs.group_id ORDER BY gs.group_id)
	          FROM group_servers gs WHERE gs.server_id = s.id), '{}') AS group_ids,
	s.last_scan_at, s.last_scan_status, s.last_scan_error,
	s.reboot_required, s.reboot_reasons, s.pending_updates, s.security_updates,
	s.release_notice, s.release_target, s.support_notice,
	s.created_at, s.updated_at,
	cg.id, cg.default_credential_id`

// serverFrom joins, for each server, the group whose default credential it
// inherits: the first group by name that has one. A server's own
// credential always wins (see scanServer).
const serverFrom = ` FROM servers s
	LEFT JOIN LATERAL (
		SELECT g.id, g.default_credential_id FROM group_servers gs JOIN groups g ON g.id = gs.group_id
		WHERE gs.server_id = s.id AND g.default_credential_id IS NOT NULL
		ORDER BY g.name LIMIT 1) cg ON true`

func scanServer(row pgx.Row) (model.Server, error) {
	var s model.Server
	err := row.Scan(
		&s.ID, &s.Name, &s.Address, &s.Port, &s.Transports, &s.CredentialID,
		&s.HostKeyFingerprint, &s.HostKeyIP, &s.HostKeyPresented,
		&s.HostKeyPresentedIP, &s.HostKeyMismatchAt,
		&s.WinRMHTTPS, &s.WinRMInsecure,
		&s.OSFamily, &s.OSID, &s.OSVersion, &s.OSName, &s.Driver, &s.Tags, &s.Timezone,
		&s.GroupIDs,
		&s.LastScanAt, &s.LastScanStatus, &s.LastScanError,
		&s.RebootRequired, &s.RebootReasons, &s.PendingUpdates, &s.SecurityUpdates,
		&s.ReleaseNotice, &s.ReleaseTarget, &s.SupportNotice,
		&s.CreatedAt, &s.UpdatedAt,
		&s.CredentialGroupID, &s.EffectiveCredentialID,
	)
	if s.CredentialID != nil {
		s.EffectiveCredentialID, s.CredentialGroupID = s.CredentialID, nil
	}
	return s, err
}

// ListServers returns servers ordered by name. Filters are combined with
// AND. A non-nil but empty GroupIDs matches nothing: a user scoped to zero
// groups must see zero servers, not all of them.
func (p *PG) ListServers(ctx context.Context, f ServerFilter) ([]model.Server, error) {
	var (
		where []string
		args  []any
	)
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.Query != "" {
		// The API validates first; a bad expression here matches nothing.
		n, err := search.Parse(f.Query)
		if err != nil {
			return nil, err
		}
		if n != nil {
			where = append(where, search.Compile(n, arg))
		}
	}
	if f.OSFamily != "" {
		where = append(where, "s.os_family = "+arg(f.OSFamily))
	}
	if f.RebootRequired != nil {
		where = append(where, "s.reboot_required = "+arg(*f.RebootRequired))
	}
	if f.HasUpdates != nil {
		if *f.HasUpdates {
			where = append(where, "s.pending_updates > 0")
		} else {
			where = append(where, "s.pending_updates = 0")
		}
	}
	if f.GroupIDs != nil {
		where = append(where, "EXISTS (SELECT 1 FROM group_servers g WHERE g.server_id = s.id AND g.group_id = ANY("+arg(f.GroupIDs)+"))")
	}
	q := "SELECT " + serverCols + serverFrom
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY s.name, s.id"

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Server{}
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// escapeLike escapes ILIKE wildcards so a search for "web_1" matches the
// literal underscore instead of any character.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// GetServer returns one server, or ErrNotFound.
func (p *PG) GetServer(ctx context.Context, id int64) (model.Server, error) {
	return p.getServer(ctx, p.pool, id)
}

// querier is the subset of pgxpool.Pool / pgx.Tx we need for reads, so the
// same helper can run inside or outside a transaction.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (p *PG) getServer(ctx context.Context, q querier, id int64) (model.Server, error) {
	s, err := scanServer(q.QueryRow(ctx, "SELECT "+serverCols+serverFrom+" WHERE s.id = $1", id))
	return s, mapErr(err)
}

// CreateServer inserts a server. Scan-derived fields (OS, updates, ...) are
// ignored: only a scan sets them. If GroupIDs is set, the server is added to
// those groups in the same transaction.
func (p *PG) CreateServer(ctx context.Context, s model.Server) (model.Server, error) {
	var out model.Server
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `
			INSERT INTO servers (name, address, port, transports, credential_id,
				host_key_fingerprint, winrm_https, winrm_insecure, tags)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id`,
			s.Name, s.Address, s.Port, strSlice(s.Transports), s.CredentialID,
			s.HostKeyFingerprint, s.WinRMHTTPS, s.WinRMInsecure, strSlice(s.Tags),
		).Scan(&id)
		if err != nil {
			return mapErr(err)
		}
		if err := setServerGroups(ctx, tx, id, s.GroupIDs); err != nil {
			return err
		}
		if err := refreshDynamicGroups(ctx, tx); err != nil {
			return err
		}
		out, err = p.getServer(ctx, tx, id)
		return err
	})
	return out, err
}

// UpdateServer replaces the user-editable fields (name, address, port,
// transports, credential, WinRM options, tags). Scan-derived fields and
// the SSH host key pin are left alone: the pin changes only through
// SetHostKeyFingerprint / ReplaceHostKeyFingerprint, so every change is
// deliberate and audited, and a concurrent edit cannot undo a TOFU pin. Group membership is replaced only when GroupIDs is
// non-nil, so a caller that does not care about groups can pass nil.
func (p *PG) UpdateServer(ctx context.Context, s model.Server) (model.Server, error) {
	var out model.Server
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		err := expectOne(tx.Exec(ctx, `
			UPDATE servers SET name = $2, address = $3, port = $4, transports = $5,
				credential_id = $6, winrm_https = $7,
				winrm_insecure = $8, tags = $9, updated_at = now()
			WHERE id = $1`,
			s.ID, s.Name, s.Address, s.Port, strSlice(s.Transports), s.CredentialID,
			s.WinRMHTTPS, s.WinRMInsecure, strSlice(s.Tags)))
		if err != nil {
			return err
		}
		if s.GroupIDs != nil {
			// Dynamic groups follow their rule, so only fixed ones are replaced.
			if _, err := tx.Exec(ctx, `DELETE FROM group_servers WHERE server_id = $1
				AND group_id IN (SELECT id FROM groups WHERE rule IS NULL)`, s.ID); err != nil {
				return err
			}
			if err := setServerGroups(ctx, tx, s.ID, s.GroupIDs); err != nil {
				return err
			}
		}
		if err := refreshDynamicGroups(ctx, tx); err != nil {
			return err
		}
		out, err = p.getServer(ctx, tx, s.ID)
		return err
	})
	return out, err
}

func setServerGroups(ctx context.Context, tx pgx.Tx, serverID int64, groupIDs []int64) error {
	if len(groupIDs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO group_servers (group_id, server_id)
		SELECT DISTINCT g, $1::bigint FROM unnest($2::bigint[]) AS g
		WHERE NOT EXISTS (SELECT 1 FROM groups d WHERE d.id = g AND d.rule IS NOT NULL)`, serverID, groupIDs)
	if isFKViolation(err) {
		return fmt.Errorf("%w: unknown group", ErrNotFound)
	}
	return mapErr(err)
}

// DeleteServer removes a server and, by cascade, its inventory, jobs,
// group memberships and reboot dependencies.
func (p *PG) DeleteServer(ctx context.Context, id int64) error {
	return expectOne(p.pool.Exec(ctx, `DELETE FROM servers WHERE id = $1`, id))
}

// SetHostKeyFingerprint pins (or, with "", resets) the SSH host key,
// remembers the IP that presented it ("" if unknown) and clears any
// recorded mismatch.
func (p *PG) SetHostKeyFingerprint(ctx context.Context, id int64, fp, ip string) error {
	return expectOne(p.pool.Exec(ctx,
		`UPDATE servers SET host_key_fingerprint = $2, host_key_ip = $3,
		        host_key_presented = '', host_key_presented_ip = '',
		        host_key_mismatch_at = NULL, updated_at = now()
		 WHERE id = $1`, id, fp, ip))
}

// ReplaceHostKeyFingerprint pins fp only if the current pin is still
// previous (compare-and-swap), and clears any recorded mismatch. A
// different current pin returns ErrConflict: someone else changed it
// since the caller looked, so the caller's decision may be stale.
func (p *PG) ReplaceHostKeyFingerprint(ctx context.Context, id int64, previous, fp, ip string) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE servers SET host_key_fingerprint = $3, host_key_ip = $4,
		        host_key_presented = '', host_key_presented_ip = '',
		        host_key_mismatch_at = NULL, updated_at = now()
		 WHERE id = $1 AND host_key_fingerprint = $2`, id, previous, fp, ip)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	if _, err := p.GetServer(ctx, id); err != nil {
		return err // ErrNotFound
	}
	return fmt.Errorf("%w: the pinned host key changed since it was read", ErrConflict)
}

// RecordHostKeyMismatch remembers the fingerprint a server presented that
// did not match its pin, and the IP it came from. The pin itself is
// never touched. isNew reports whether this fingerprint/IP pair was not
// already recorded, so callers audit a mismatch once rather than on every
// failed job.
func (p *PG) RecordHostKeyMismatch(ctx context.Context, id int64, presented, ip string) (isNew bool, err error) {
	tag, err := p.pool.Exec(ctx,
		`UPDATE servers SET host_key_presented = $2, host_key_presented_ip = $3,
		        host_key_mismatch_at = now()
		 WHERE id = $1 AND (host_key_presented <> $2 OR host_key_presented_ip <> $3)`, id, presented, ip)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return true, nil
	}
	if _, err := p.GetServer(ctx, id); err != nil {
		return false, err
	}
	return false, nil
}

// SaveScanResult atomically replaces a server's packages and updates and
// refreshes its summary columns, so readers never see half a scan.
// Inventory rows are bulk-loaded with COPY: a Windows host can report
// thousands of packages and hotfixes.
//
// In the same transaction it diffs the previous inventory against the new
// one and appends the differences to package_history (see history.go).
func (p *PG) SaveScanResult(ctx context.Context, serverID int64, r ScanResult) error {
	security := 0
	for _, u := range r.Updates {
		if u.Security {
			security++
		}
	}
	return p.inTx(ctx, func(tx pgx.Tx) error {
		// loadPrevious locks the server row (FOR UPDATE), serializing
		// concurrent scans of the same server, and returns what we diff
		// against before the UPDATE below overwrites the OS columns.
		prev, err := loadPrevious(ctx, tx, serverID)
		if err != nil {
			return err
		}
		err = expectOne(tx.Exec(ctx, `
			UPDATE servers SET os_family = $2, os_id = $3, os_version = $4, os_name = $5,
				driver = $6, last_scan_at = now(), last_scan_status = 'ok', last_scan_error = '',
				reboot_required = $7, reboot_reasons = $8, pending_updates = $9,
				security_updates = $10, updated_at = now(),
				timezone = CASE WHEN $11 <> '' THEN $11 ELSE timezone END,
				release_notice = $12, release_target = $13, support_notice = $14
			WHERE id = $1`,
			serverID, r.OSFamily, r.OSID, r.OSVersion, r.OSName, r.Driver,
			r.RebootRequired, strSlice(r.RebootReasons), len(r.Updates), security, r.Timezone,
			r.ReleaseNotice, r.ReleaseTarget, r.SupportNotice))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM server_packages WHERE server_id = $1`, serverID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM server_updates WHERE server_id = $1`, serverID); err != nil {
			return err
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"server_packages"},
			[]string{"server_id", "name", "version", "arch", "source"},
			pgx.CopyFromSlice(len(r.Packages), func(i int) ([]any, error) {
				pk := r.Packages[i]
				return []any{serverID, pk.Name, pk.Version, pk.Arch, pk.Source}, nil
			}))
		if err != nil {
			return err
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"server_updates"},
			[]string{"server_id", "name", "current_version", "new_version", "arch",
				"security", "severity", "advisory", "kb", "title", "reboot_likely"},
			pgx.CopyFromSlice(len(r.Updates), func(i int) ([]any, error) {
				u := r.Updates[i]
				return []any{serverID, u.Name, u.CurrentVersion, u.NewVersion, u.Arch,
					u.Security, u.Severity, u.Advisory, u.KB, u.Title, u.RebootLikely}, nil
			}))
		if err != nil {
			return err
		}
		return recordHistory(ctx, tx, serverID, prev, r)
	})
}

// SaveScanError records a failed scan. The previous inventory is kept on
// purpose: stale data with an error badge is more useful than nothing.
func (p *PG) SaveScanError(ctx context.Context, serverID int64, msg string) error {
	return expectOne(p.pool.Exec(ctx, `
		UPDATE servers SET last_scan_at = now(), last_scan_status = 'error',
			last_scan_error = $2, updated_at = now()
		WHERE id = $1`, serverID, msg))
}

// ListPackages returns a server's installed packages ordered by name,
// optionally filtered by a case-insensitive substring of the name.
// An unknown server yields an empty list, not ErrNotFound.
func (p *PG) ListPackages(ctx context.Context, serverID int64, query string) ([]model.Package, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT name, version, arch, source FROM server_packages
		WHERE server_id = $1 AND ($2 = '' OR name ILIKE '%' || $3 || '%')
		ORDER BY name, arch, version`, serverID, query, escapeLike(query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Package{}
	for rows.Next() {
		var pk model.Package
		if err := rows.Scan(&pk.Name, &pk.Version, &pk.Arch, &pk.Source); err != nil {
			return nil, err
		}
		out = append(out, pk)
	}
	return out, rows.Err()
}

// ListUpdates returns a server's available updates, security first.
func (p *PG) ListUpdates(ctx context.Context, serverID int64) ([]model.Update, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT name, current_version, new_version, arch, security, severity,
			advisory, kb, title, reboot_likely
		FROM server_updates WHERE server_id = $1
		ORDER BY security DESC, name, arch`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Update{}
	for rows.Next() {
		var u model.Update
		if err := rows.Scan(&u.Name, &u.CurrentVersion, &u.NewVersion, &u.Arch, &u.Security,
			&u.Severity, &u.Advisory, &u.KB, &u.Title, &u.RebootLikely); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
