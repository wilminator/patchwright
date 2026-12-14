// Package agentmgmt is central management of patchwright-agent: the
// Postgres-backed agent registry and enrollment tokens the gateway uses,
// the persisted gateway CA, the deploy_agent and remove_agent jobs, and the
// /api/v1/agents endpoints. See docs/agent.md for the flows it implements.
//
// How it fits with its neighbours:
//
//   - internal/gateway accepts tunnels and needs an EnrollmentStore; PG in
//     this package is the production one (the gateway package only ships an
//     in-memory store).
//   - internal/jobs runs our two job kinds; Manager.RegisterJobs plugs them
//     into a jobs.Runner.
//   - internal/agent/deploy writes the install script; the cleanup scripts
//     for offline agents come from scripts/agent-cleanup (embedded).
package agentmgmt

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/agentproto"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/pki"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// Migrations holds this package's goose migrations (00500+). Run them with
// store.RunGooseMigrations(ctx, pool, agentmgmt.Migrations, "migrations",
// MigrationsTable) after the core migrations (they reference servers).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_agentmgmt_version"

// Agent statuses.
const (
	StatusActive  = "active"  // enrolled and allowed to connect
	StatusStale   = "stale"   // revoked by cleanup-stale (not seen for N days)
	StatusRevoked = "revoked" // revoked by an admin; host may still have files
	StatusRemoved = "removed" // revoked and removal (central or forced) done
)

// DB is the subset of pgx we use; *pgxpool.Pool satisfies it.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Agent is the registry row, as the API shows it. Connected and RemoteAddr
// come from the live gateway (when it runs in this process), not the DB.
type Agent struct {
	ID           string     `json:"id"`
	ServerID     *int64     `json:"server_id"`
	Hostname     string     `json:"hostname"`
	OS           string     `json:"os"`
	Arch         string     `json:"arch"`
	Version      string     `json:"version"`
	CertSerial   string     `json:"cert_serial"`
	CertNotAfter *time.Time `json:"cert_not_after"`
	EnrolledAt   time.Time  `json:"enrolled_at"`
	LastSeenAt   *time.Time `json:"last_seen_at"`
	RevokedAt    *time.Time `json:"revoked_at"`
	RemovedAt    *time.Time `json:"removed_at"`
	Status       string     `json:"status"`
	// GatewayServers is this agent's own gateway address list, overriding
	// the fleet-wide one; nil means "use the fleet-wide list".
	GatewayServers []string `json:"gateway_servers"`
	Connected      bool     `json:"connected"`
	RemoteAddr     string   `json:"remote_addr,omitempty"`
	// AgentServers is the list the connected agent reports having (from
	// the live gateway). Empty when offline or for agents too old to
	// report it.
	AgentServers []string `json:"agent_servers,omitempty"`

	// Self-update (see update.go). The first group is stored; the second
	// is worked out for the API by Manager.decorate.
	Features          []string                 `json:"-"`
	UpdateReport      *agentproto.UpdateReport `json:"-"`
	UpdateTarget      string                   `json:"-"`
	UpdateFrom        string                   `json:"-"`
	UpdateRequestedAt *time.Time               `json:"-"`
	UpdateRequestedBy string                   `json:"-"`
	LatestVersion     string                   `json:"latest_version,omitempty"`
	Outdated          bool                     `json:"outdated"`
	UpdateSupported   *bool                    `json:"update_supported,omitempty"` // nil = unknown (offline, never reported)
	Update            *UpdateInfo              `json:"update,omitempty"`
	UpdateUnavailable string                   `json:"update_unavailable,omitempty"`
}

// PG is the Postgres agent store. It implements gateway.EnrollmentStore
// plus the gateway's optional CertRevocationChecker and SeenRecorder.
type PG struct{ DB DB }

var (
	_ gateway.EnrollmentStore       = (*PG)(nil)
	_ gateway.CertRevocationChecker = (*PG)(nil)
	_ gateway.SeenRecorder          = (*PG)(nil)
)

// NewPG returns a PG over db.
func NewPG(db DB) *PG { return &PG{DB: db} }

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "23505" || pg.Code == "23503") {
		return fmt.Errorf("%w: %s", store.ErrConflict, pg.Detail)
	}
	return err
}

// ---- gateway.EnrollmentStore ----

func (p *PG) CreateEnrollmentToken(ctx context.Context, t gateway.EnrollmentToken) error {
	_, err := p.DB.Exec(ctx, `INSERT INTO agent_enrollment_tokens (hash, server_id, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, t.Hash, t.ServerID, t.CreatedBy, t.CreatedAt, t.ExpiresAt)
	return mapErr(err)
}

// ConsumeEnrollmentToken is one conditional UPDATE. Postgres row locking
// makes it atomic: if two enrollments race with the same token, the second
// UPDATE waits for the first, re-checks "used_at IS NULL", matches nothing
// and gets ErrTokenInvalid.
func (p *PG) ConsumeEnrollmentToken(ctx context.Context, hash, agentID string, now time.Time) (gateway.EnrollmentToken, error) {
	var t gateway.EnrollmentToken
	var used time.Time
	err := p.DB.QueryRow(ctx, `UPDATE agent_enrollment_tokens SET used_at = $3, agent_id = $2
		WHERE hash = $1 AND used_at IS NULL AND expires_at > $3
		RETURNING hash, server_id, created_by, created_at, expires_at, used_at, agent_id`,
		hash, agentID, now).Scan(&t.Hash, &t.ServerID, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &used, &t.AgentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, gateway.ErrTokenInvalid
	}
	if err != nil {
		return t, err
	}
	t.UsedAt = &used
	return t, nil
}

// SaveAgent upserts the fields the gateway owns. Two rules protect
// decisions made elsewhere from a stale in-memory copy in the gateway:
//
//   - revocation is one-way: Revoked=false never clears revoked_at, so a
//     tunnel that connected just before an admin revoked the agent cannot
//     un-revoke it by saving its heartbeat;
//   - a nil ServerID keeps the stored link (made by deploy_agent or an
//     admin), instead of erasing it.
func (p *PG) SaveAgent(ctx context.Context, a gateway.AgentRecord) error {
	var notAfter *time.Time
	if !a.CertNotAfter.IsZero() {
		notAfter = &a.CertNotAfter
	}
	var seen *time.Time
	if !a.LastSeenAt.IsZero() {
		seen = &a.LastSeenAt
	}
	var bootPtr *time.Time
	if !a.BootTime.IsZero() {
		bootPtr = &a.BootTime
	}
	var reportJSON []byte
	if a.Update != nil {
		reportJSON, _ = json.Marshal(a.Update)
	}
	enrolled := a.EnrolledAt
	if enrolled.IsZero() {
		enrolled = time.Now()
	}
	_, err := p.DB.Exec(ctx, `INSERT INTO agents (id, server_id, hostname, os, arch, version, cert_serial,
			cert_not_after, enrolled_at, last_seen_at, revoked_at, status, boot_time, reboot_needed,
			features, update_report)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, CASE WHEN $11 THEN now() END,
			CASE WHEN $11 THEN 'revoked' ELSE 'active' END, $12, $13, $14, $15)
		ON CONFLICT (id) DO UPDATE SET
			server_id = COALESCE(EXCLUDED.server_id, agents.server_id),
			hostname = EXCLUDED.hostname, os = EXCLUDED.os, arch = EXCLUDED.arch,
			version = EXCLUDED.version, cert_serial = EXCLUDED.cert_serial,
			cert_not_after = EXCLUDED.cert_not_after,
			features = EXCLUDED.features,
			update_report = COALESCE(EXCLUDED.update_report, agents.update_report),
			boot_time = COALESCE(EXCLUDED.boot_time, agents.boot_time),
			reboot_needed = CASE WHEN EXCLUDED.boot_time IS NULL THEN agents.reboot_needed ELSE EXCLUDED.reboot_needed END,
			last_seen_at = GREATEST(agents.last_seen_at, EXCLUDED.last_seen_at),
			revoked_at = CASE WHEN $11 THEN COALESCE(agents.revoked_at, now()) ELSE agents.revoked_at END,
			status = CASE WHEN $11 AND agents.status = 'active' THEN 'revoked' ELSE agents.status END`,
		a.ID, a.ServerID, a.Hostname, a.OS, a.Arch, a.Version, a.CertSerial, notAfter, enrolled, seen, a.Revoked, bootPtr, a.RebootNeeded,
		a.Features, reportJSON)
	return mapErr(err)
}

func (p *PG) GetAgent(ctx context.Context, id string) (gateway.AgentRecord, error) {
	a, err := p.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return gateway.AgentRecord{}, gateway.ErrAgentNotFound
	}
	if err != nil {
		return gateway.AgentRecord{}, err
	}
	r := gateway.AgentRecord{Features: a.Features, Update: a.UpdateReport, ID: a.ID, ServerID: a.ServerID, Hostname: a.Hostname, OS: a.OS, Arch: a.Arch,
		Version: a.Version, CertSerial: a.CertSerial, EnrolledAt: a.EnrolledAt, Revoked: a.RevokedAt != nil,
		Servers: a.GatewayServers}
	if a.CertNotAfter != nil {
		r.CertNotAfter = *a.CertNotAfter
	}
	if a.LastSeenAt != nil {
		r.LastSeenAt = *a.LastSeenAt
	}
	return r, nil
}

// IsCertRevoked implements gateway.CertRevocationChecker.
func (p *PG) IsCertRevoked(ctx context.Context, serialHex string) (bool, error) {
	var ok bool
	err := p.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_revoked_certs WHERE serial = $1)`, serialHex).Scan(&ok)
	return ok, err
}

// RecordUpdateRequest remembers that an update of the agent to target was
// started by actor now. The UI reads it to show "updating" until the agent
// reports the new version or a failure.
func (p *PG) RecordUpdateRequest(ctx context.Context, id, from, target, actor string, at time.Time) error {
	_, err := p.DB.Exec(ctx, `UPDATE agents SET update_target = $2, update_from = $3, update_requested_by = $4,
		update_requested_at = $5 WHERE id = $1`, id, target, from, actor, at)
	return err
}

// TouchAgent implements gateway.SeenRecorder.
func (p *PG) TouchAgent(ctx context.Context, id string, at time.Time) error {
	_, err := p.DB.Exec(ctx, `UPDATE agents SET last_seen_at = GREATEST(last_seen_at, $2) WHERE id = $1`, id, at)
	return err
}

// ---- registry ----

const agentCols = `id, server_id, hostname, os, arch, version, cert_serial, cert_not_after,
	enrolled_at, last_seen_at, revoked_at, removed_at, status, gateway_servers,
	features, update_report, update_target, update_from, update_requested_at, update_requested_by`

func scanAgent(row pgx.Row) (Agent, error) {
	var a Agent
	var report []byte
	var target, from, by *string
	err := row.Scan(&a.ID, &a.ServerID, &a.Hostname, &a.OS, &a.Arch, &a.Version, &a.CertSerial, &a.CertNotAfter,
		&a.EnrolledAt, &a.LastSeenAt, &a.RevokedAt, &a.RemovedAt, &a.Status, &a.GatewayServers,
		&a.Features, &report, &target, &from, &a.UpdateRequestedAt, &by)
	a.UpdateTarget, a.UpdateFrom, a.UpdateRequestedBy = deref(target), deref(from), deref(by)
	if err == nil && len(report) > 0 {
		var r agentproto.UpdateReport
		if json.Unmarshal(report, &r) == nil {
			a.UpdateReport = &r
		}
	}
	return a, mapErr(err)
}

func (p *PG) queryAgents(ctx context.Context, sql string, args ...any) ([]Agent, error) {
	rows, err := p.DB.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get returns one agent or store.ErrNotFound.
func (p *PG) Get(ctx context.Context, id string) (Agent, error) {
	return scanAgent(p.DB.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE id = $1`, id))
}

// Filter narrows List.
type Filter struct {
	ServerID       *int64
	IncludeRemoved bool // also list removed agents (history)
}

// List returns agents, newest enrollment first.
func (p *PG) List(ctx context.Context, f Filter) ([]Agent, error) {
	return p.queryAgents(ctx, `SELECT `+agentCols+` FROM agents
		WHERE ($1::bigint IS NULL OR server_id = $1) AND ($2 OR status <> 'removed')
		ORDER BY enrolled_at DESC, id`, f.ServerID, f.IncludeRemoved)
}

// BootReport returns what the newest active agent of serverID reported
// about its boot in its latest Hello.
func (p *PG) BootReport(ctx context.Context, serverID int64) (boot time.Time, needed *bool, ok bool) {
	var b *time.Time
	err := p.DB.QueryRow(ctx, `SELECT boot_time, reboot_needed FROM agents
		WHERE server_id = $1 AND status = 'active' ORDER BY enrolled_at DESC LIMIT 1`, serverID).Scan(&b, &needed)
	if err != nil || b == nil {
		return time.Time{}, nil, false
	}
	return *b, needed, true
}

// ActiveForServer returns the newest active agent linked to serverID.
func (p *PG) ActiveForServer(ctx context.Context, serverID int64) (Agent, error) {
	return scanAgent(p.DB.QueryRow(ctx, `SELECT `+agentCols+` FROM agents
		WHERE server_id = $1 AND status = 'active' ORDER BY enrolled_at DESC LIMIT 1`, serverID))
}

// ConnectedSince returns the newest active agent for serverID that enrolled
// at or after since and has connected at least once (last_seen_at is set
// by the gateway when the tunnel comes up). deploy_agent polls this: it
// works even when the gateway runs in a different process.
func (p *PG) ConnectedSince(ctx context.Context, serverID int64, since time.Time) (Agent, error) {
	return scanAgent(p.DB.QueryRow(ctx, `SELECT `+agentCols+` FROM agents
		WHERE server_id = $1 AND status = 'active' AND enrolled_at >= $2 AND last_seen_at IS NOT NULL
		ORDER BY enrolled_at DESC LIMIT 1`, serverID, since))
}

// LinkServer attaches an agent to a server record.
func (p *PG) LinkServer(ctx context.Context, agentID string, serverID int64) error {
	tag, err := p.DB.Exec(ctx, `UPDATE agents SET server_id = $2 WHERE id = $1`, agentID, serverID)
	if err == nil && tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return mapErr(err)
}

// Revoke marks the agent revoked (idempotent) and adds its current
// certificate serial to the revocation list, in one transaction. status
// becomes newStatus unless the agent is already further along
// (removed stays removed).
func (p *PG) Revoke(ctx context.Context, agentID, newStatus, reason string) (Agent, error) {
	tx, err := p.DB.Begin(ctx)
	if err != nil {
		return Agent{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	a, err := scanAgent(tx.QueryRow(ctx, `UPDATE agents SET
			revoked_at = COALESCE(revoked_at, now()),
			removed_at = CASE WHEN $2 = 'removed' THEN COALESCE(removed_at, now()) ELSE removed_at END,
			status = CASE WHEN status = 'removed' THEN status ELSE $2 END
		WHERE id = $1 RETURNING `+agentCols, agentID, newStatus))
	if err != nil {
		return Agent{}, err
	}
	if a.CertSerial != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_revoked_certs (serial, agent_id, reason) VALUES ($1, $2, $3)
			ON CONFLICT (serial) DO NOTHING`, a.CertSerial, a.ID, reason); err != nil {
			return Agent{}, err
		}
	}
	return a, tx.Commit(ctx)
}

// ListStale returns active agents whose last contact (or enrollment, if
// they never connected) is before cutoff.
func (p *PG) ListStale(ctx context.Context, cutoff time.Time) ([]Agent, error) {
	return p.queryAgents(ctx, `SELECT `+agentCols+` FROM agents
		WHERE status = 'active' AND COALESCE(last_seen_at, enrolled_at) < $1
		ORDER BY COALESCE(last_seen_at, enrolled_at)`, cutoff)
}

// SetAgentServers stores an agent's own gateway address list; nil clears
// the override so the agent follows the fleet-wide list again.
func (p *PG) SetAgentServers(ctx context.Context, agentID string, servers []string) (Agent, error) {
	return scanAgent(p.DB.QueryRow(ctx, `UPDATE agents SET gateway_servers = $2 WHERE id = $1 RETURNING `+agentCols,
		agentID, servers))
}

// ---- gateway addresses ----

// GatewayServers returns the stored fleet-wide address list, or
// store.ErrNotFound while no admin has saved one.
func (p *PG) GatewayServers(ctx context.Context) ([]string, error) {
	var out []string
	err := p.DB.QueryRow(ctx, `SELECT servers FROM gateway_settings WHERE id = 1`).Scan(&out)
	return out, mapErr(err)
}

// SetGatewayServers stores the fleet-wide address list.
func (p *PG) SetGatewayServers(ctx context.Context, servers []string, by string) error {
	_, err := p.DB.Exec(ctx, `INSERT INTO gateway_settings (id, servers, updated_at, updated_by) VALUES (1, $1, now(), $2)
		ON CONFLICT (id) DO UPDATE SET servers = EXCLUDED.servers, updated_at = now(), updated_by = EXCLUDED.updated_by`,
		servers, by)
	return mapErr(err)
}

// ---- gateway CA ----

// LoadOrCreateCA returns the persisted gateway CA, creating and storing a
// new one on first start. The private key is sealed with the vault, so a
// database dump alone cannot mint agent certificates.
//
// Several replicas may start at once: INSERT ... ON CONFLICT DO NOTHING
// lets exactly one CA win, and everyone then reads that one back.
func (p *PG) LoadOrCreateCA(ctx context.Context, sealer vault.Sealer, commonName string) (*pki.CA, error) {
	if ca, err := p.loadCA(ctx, sealer); !errors.Is(err, store.ErrNotFound) {
		return ca, err
	}
	ca, err := pki.NewCA(commonName)
	if err != nil {
		return nil, err
	}
	keyPEM, err := ca.KeyPEM()
	if err != nil {
		return nil, err
	}
	ct, wk, err := sealer.Seal(ctx, keyPEM)
	clear(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("seal CA key: %w", err)
	}
	if _, err := p.DB.Exec(ctx, `INSERT INTO gateway_ca (id, cert_pem, key_ciphertext, key_wrapped)
		VALUES (1, $1, $2, $3) ON CONFLICT (id) DO NOTHING`, string(ca.CertPEM()), ct, wk); err != nil {
		return nil, err
	}
	return p.loadCA(ctx, sealer)
}

func (p *PG) loadCA(ctx context.Context, sealer vault.Sealer) (*pki.CA, error) {
	var certPEM string
	var ct, wk []byte
	err := p.DB.QueryRow(ctx, `SELECT cert_pem, key_ciphertext, key_wrapped FROM gateway_ca WHERE id = 1`).Scan(&certPEM, &ct, &wk)
	if err != nil {
		return nil, mapErr(err)
	}
	keyPEM, err := sealer.Open(ctx, ct, wk)
	if err != nil {
		return nil, fmt.Errorf("open CA key: %w", err)
	}
	defer clear(keyPEM)
	return pki.LoadCA([]byte(certPEM), keyPEM)
}

// CAFingerprint returns the stored CA's fingerprint without unsealing the
// key (the API role needs it for install commands; it never signs).
func (p *PG) CAFingerprint(ctx context.Context) (string, error) {
	var certPEM string
	if err := p.DB.QueryRow(ctx, `SELECT cert_pem FROM gateway_ca WHERE id = 1`).Scan(&certPEM); err != nil {
		return "", mapErr(err)
	}
	c, err := pki.ParseCertPEM([]byte(certPEM))
	if err != nil {
		return "", err
	}
	return pki.Fingerprint(c), nil
}

// AgentForToken returns the agent that enrolled with the token whose hash
// is given, or store.ErrNotFound while the token is unused.
func (p *PG) AgentForToken(ctx context.Context, hash string) (Agent, error) {
	return scanAgent(p.DB.QueryRow(ctx, `SELECT `+prefixed("a.", agentCols)+`
		FROM agent_enrollment_tokens t JOIN agents a ON a.id = t.agent_id
		WHERE t.hash = $1`, hash))
}

// prefixed qualifies each column in a comma-separated list.
func prefixed(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = prefix + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
