package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/store"
)

// sqlb builds a WHERE clause with numbered placeholders, so user input
// only ever travels as query arguments, never as SQL text.
type sqlb struct {
	where []string
	args  []any
}

func (b *sqlb) arg(v any) string {
	b.args = append(b.args, v)
	return fmt.Sprintf("$%d", len(b.args))
}

func (b *sqlb) add(cond string) { b.where = append(b.where, cond) }

func (b *sqlb) sql() string {
	if len(b.where) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(b.where, " AND ")
}

// page appends LIMIT/OFFSET.
func (b *sqlb) page(limit, offset int) string {
	s := " LIMIT " + b.arg(limit)
	if offset > 0 {
		s += " OFFSET " + b.arg(offset)
	}
	return s
}

// servers restricts a server id column to the caller's scope and the
// optional group_id filter. Every server-bound report goes through this,
// so RBAC filtering cannot be forgotten in one of them.
func (b *sqlb) servers(col string, rq *request) {
	if rq.scope != nil {
		b.add(fmt.Sprintf("EXISTS (SELECT 1 FROM group_servers gs WHERE gs.server_id = %s AND gs.group_id = ANY(%s))",
			col, b.arg(rq.scope)))
	}
	if rq.groupID != nil {
		b.add(fmt.Sprintf("EXISTS (SELECT 1 FROM group_servers gs WHERE gs.server_id = %s AND gs.group_id = %s)",
			col, b.arg(*rq.groupID)))
	}
}

func (b *sqlb) timeRange(col string, rq *request) {
	if rq.since != nil {
		b.add(col + " >= " + b.arg(*rq.since))
	}
	if rq.until != nil {
		b.add(col + " < " + b.arg(*rq.until))
	}
}

func (b *sqlb) eq(col, v string) {
	if v != "" {
		b.add(col + " = " + b.arg(v))
	}
}

func (b *sqlb) like(col, v string) {
	if v != "" {
		b.add(col + " ILIKE " + b.arg("%"+escapeLike(v)+"%"))
	}
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// query runs sql and scans each row with pgx.RowToStructByPos: the
// struct's fields must be in SELECT column order (fields tagged db:"-"
// are skipped).
func query[T any](ctx context.Context, db DB, sql string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[T])
}

// ---------------------------------------------------------------------
// Current software versions

// SoftwareRow is one installed package or detected third-party app.
type SoftwareRow struct {
	ServerID   int64  `json:"server_id"`
	ServerName string `json:"server_name"`
	OSFamily   string `json:"os_family"`
	Kind       string `json:"kind"` // package | app
	Name       string `json:"name"`
	Version    string `json:"version"`
	Arch       string `json:"arch"`
	Source     string `json:"source"` // dpkg | rpm | registry | hotfix | catalog
	// AvailableVersion is the pending update for a package, or the
	// latest known version of an app when it is newer; "" if current.
	AvailableVersion string     `json:"available_version"`
	CheckedAt        *time.Time `json:"checked_at"` // last scan / app check
}

var softwareCols = []column[SoftwareRow]{
	{"server_id", func(r SoftwareRow) string { return fmtInt(r.ServerID) }},
	{"server_name", func(r SoftwareRow) string { return r.ServerName }},
	{"os_family", func(r SoftwareRow) string { return r.OSFamily }},
	{"kind", func(r SoftwareRow) string { return r.Kind }},
	{"name", func(r SoftwareRow) string { return r.Name }},
	{"version", func(r SoftwareRow) string { return r.Version }},
	{"arch", func(r SoftwareRow) string { return r.Arch }},
	{"source", func(r SoftwareRow) string { return r.Source }},
	{"available_version", func(r SoftwareRow) string { return r.AvailableVersion }},
	{"checked_at", func(r SoftwareRow) string { return fmtTimePtr(r.CheckedAt) }},
}

// softwareInventory is the union of packages (store) and detected apps
// (catalog) with the same columns, so one report covers both. The
// LEFT JOIN LATERAL picks the pending update for that package, if any.
const softwareInventory = `
	SELECT s.id AS server_id, s.name AS server_name, s.os_family, 'package' AS kind,
		p.name, p.version, p.arch, p.source,
		COALESCE(u.new_version, '') AS available_version, s.last_scan_at AS checked_at
	FROM server_packages p
	JOIN servers s ON s.id = p.server_id
	LEFT JOIN LATERAL (SELECT new_version FROM server_updates su
		WHERE su.server_id = p.server_id AND su.name = p.name
		AND (su.arch = p.arch OR su.arch = '' OR p.arch = '') LIMIT 1) u ON true
	UNION ALL
	SELECT s.id, s.name, s.os_family, 'app', d.name, a.installed_version, '', 'catalog',
		CASE WHEN a.update_available THEN a.latest_version ELSE '' END, a.checked_at
	FROM app_statuses a
	JOIN app_definitions d ON d.id = a.app_id
	JOIN servers s ON s.id = a.server_id`

func (h *Handler) software(w http.ResponseWriter, r *http.Request, rq *request) error {
	serverID, err := rq.q.id("server_id")
	if err != nil {
		return err
	}
	fetch := func(ctx context.Context, limit, offset int) ([]SoftwareRow, error) {
		var b sqlb
		b.servers("i.server_id", rq)
		if serverID != nil {
			b.add("i.server_id = " + b.arg(*serverID))
		}
		b.like("i.name", rq.q.str("q"))
		b.eq("i.os_family", rq.q.str("os_family"))
		b.eq("i.kind", rq.q.str("kind"))
		sql := "SELECT * FROM (" + softwareInventory + ") i" + b.sql() +
			" ORDER BY i.server_name, i.server_id, i.kind DESC, i.name, i.arch, i.version" + b.page(limit, offset)
		return query[SoftwareRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "software", softwareCols, fetch, nil)
}

// SoftwareSummaryRow counts the servers running one version of one
// package or app: the "version spread" across the fleet.
type SoftwareSummaryRow struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Servers int64  `json:"servers"`
	// Versions is how many distinct versions of Name exist in the
	// selection; above 1 means the fleet is not uniform.
	Versions int64 `json:"versions"`
}

var softwareSummaryCols = []column[SoftwareSummaryRow]{
	{"kind", func(r SoftwareSummaryRow) string { return r.Kind }},
	{"name", func(r SoftwareSummaryRow) string { return r.Name }},
	{"version", func(r SoftwareSummaryRow) string { return r.Version }},
	{"servers", func(r SoftwareSummaryRow) string { return fmtInt(r.Servers) }},
	{"versions", func(r SoftwareSummaryRow) string { return fmtInt(r.Versions) }},
}

func (h *Handler) softwareSummary(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]SoftwareSummaryRow, error) {
		var b sqlb
		b.servers("i.server_id", rq)
		b.like("i.name", rq.q.str("q"))
		b.eq("i.os_family", rq.q.str("os_family"))
		b.eq("i.kind", rq.q.str("kind"))
		// The window function counts versions per name after grouping,
		// in the same pass.
		sql := `SELECT kind, name, version, count(DISTINCT server_id) AS servers,
				count(*) OVER (PARTITION BY kind, name) AS versions
			FROM (` + softwareInventory + `) i` + b.sql() + `
			GROUP BY kind, name, version
			ORDER BY name, kind DESC, servers DESC, version` + b.page(limit, offset)
		return query[SoftwareSummaryRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "software-summary", softwareSummaryCols, fetch, nil)
}

// ---------------------------------------------------------------------
// Update history

var historyCols = []column[store.PackageChange]{
	{"id", func(c store.PackageChange) string { return fmtInt(c.ID) }},
	{"detected_at", func(c store.PackageChange) string { return fmtTime(c.DetectedAt) }},
	{"server_id", func(c store.PackageChange) string { return fmtInt(c.ServerID) }},
	{"server_name", func(c store.PackageChange) string { return c.ServerName }},
	{"change", func(c store.PackageChange) string { return c.Change }},
	{"name", func(c store.PackageChange) string { return c.Name }},
	{"arch", func(c store.PackageChange) string { return c.Arch }},
	{"old_version", func(c store.PackageChange) string { return c.OldVersion }},
	{"new_version", func(c store.PackageChange) string { return c.NewVersion }},
	{"job_id", func(c store.PackageChange) string { return fmtIDPtr(c.JobID) }},
}

func (h *Handler) updateHistory(w http.ResponseWriter, r *http.Request, rq *request) error {
	serverID, err := rq.q.id("server_id")
	if err != nil {
		return err
	}
	f := store.HistoryFilter{ServerID: serverID, GroupID: rq.groupID, Scope: rq.scope,
		Since: rq.since, Until: rq.until, Query: rq.q.str("q"), Change: rq.q.str("change")}
	fetch := func(ctx context.Context, limit, offset int) ([]store.PackageChange, error) {
		f.Limit, f.Offset = limit, offset
		return h.History.ListPackageHistory(ctx, f)
	}
	return respond(h, w, r, rq, "update-history", historyCols, fetch, nil)
}

// ---------------------------------------------------------------------
// Available updates

// AvailableUpdateRow is one pending OS update or newer third-party app.
type AvailableUpdateRow struct {
	ServerID       int64  `json:"server_id"`
	ServerName     string `json:"server_name"`
	Kind           string `json:"kind"` // package | app
	Name           string `json:"name"`
	Arch           string `json:"arch"`
	CurrentVersion string `json:"current_version"`
	NewVersion     string `json:"new_version"`
	Security       bool   `json:"security"`
	Severity       string `json:"severity"`
	Advisory       string `json:"advisory"`
	KB             string `json:"kb"`
	Title          string `json:"title"`
	RebootLikely   bool   `json:"reboot_likely"`
}

var availableCols = []column[AvailableUpdateRow]{
	{"server_id", func(r AvailableUpdateRow) string { return fmtInt(r.ServerID) }},
	{"server_name", func(r AvailableUpdateRow) string { return r.ServerName }},
	{"kind", func(r AvailableUpdateRow) string { return r.Kind }},
	{"name", func(r AvailableUpdateRow) string { return r.Name }},
	{"arch", func(r AvailableUpdateRow) string { return r.Arch }},
	{"current_version", func(r AvailableUpdateRow) string { return r.CurrentVersion }},
	{"new_version", func(r AvailableUpdateRow) string { return r.NewVersion }},
	{"security", func(r AvailableUpdateRow) string { return fmtBool(r.Security) }},
	{"severity", func(r AvailableUpdateRow) string { return r.Severity }},
	{"advisory", func(r AvailableUpdateRow) string { return r.Advisory }},
	{"kb", func(r AvailableUpdateRow) string { return r.KB }},
	{"title", func(r AvailableUpdateRow) string { return r.Title }},
	{"reboot_likely", func(r AvailableUpdateRow) string { return fmtBool(r.RebootLikely) }},
}

// UpdateTotals summarizes one server's pending updates.
type UpdateTotals struct {
	ServerID   int64  `json:"server_id"`
	ServerName string `json:"server_name"`
	Total      int64  `json:"total"`
	Security   int64  `json:"security"`
	Critical   int64  `json:"critical"`
	Important  int64  `json:"important"`
	Moderate   int64  `json:"moderate"`
	Low        int64  `json:"low"`
	Apps       int64  `json:"apps"` // third-party apps with a newer version
}

// pendingUpdates is OS updates plus third-party apps that have a newer
// version, in one shape. Apps carry no security flag or severity: the
// catalog only knows "newer version exists".
const pendingUpdates = `
	SELECT s.id AS server_id, s.name AS server_name, 'package' AS kind, u.name, u.arch,
		u.current_version, u.new_version, u.security, u.severity, u.advisory, u.kb, u.title, u.reboot_likely
	FROM server_updates u JOIN servers s ON s.id = u.server_id
	UNION ALL
	SELECT s.id, s.name, 'app', d.name, '', a.installed_version, a.latest_version,
		false, '', '', '', '', false
	FROM app_statuses a
	JOIN app_definitions d ON d.id = a.app_id
	JOIN servers s ON s.id = a.server_id
	WHERE a.update_available`

func (h *Handler) availableUpdates(w http.ResponseWriter, r *http.Request, rq *request) error {
	serverID, err := rq.q.id("server_id")
	if err != nil {
		return err
	}
	secOnly, err := rq.q.boolean("security_only", false)
	if err != nil {
		return err
	}
	where := func() *sqlb {
		var b sqlb
		b.servers("x.server_id", rq)
		if serverID != nil {
			b.add("x.server_id = " + b.arg(*serverID))
		}
		if secOnly {
			b.add("x.security")
		}
		b.eq("lower(x.severity)", strings.ToLower(rq.q.str("severity")))
		b.like("x.name", rq.q.str("q"))
		return &b
	}
	fetch := func(ctx context.Context, limit, offset int) ([]AvailableUpdateRow, error) {
		b := where()
		sql := "SELECT * FROM (" + pendingUpdates + ") x" + b.sql() +
			" ORDER BY x.server_name, x.server_id, x.security DESC, x.name, x.arch" + b.page(limit, offset)
		return query[AvailableUpdateRow](ctx, h.DB, sql, b.args...)
	}
	var extra map[string]any
	if !rq.csv {
		// Totals cover every matching row, not only this page.
		b := where()
		totals, err := query[UpdateTotals](r.Context(), h.DB, `
			SELECT server_id, server_name, count(*),
				count(*) FILTER (WHERE security),
				count(*) FILTER (WHERE lower(severity) = 'critical'),
				count(*) FILTER (WHERE lower(severity) = 'important'),
				count(*) FILTER (WHERE lower(severity) = 'moderate'),
				count(*) FILTER (WHERE lower(severity) = 'low'),
				count(*) FILTER (WHERE kind = 'app')
			FROM (`+pendingUpdates+`) x`+b.sql()+`
			GROUP BY server_id, server_name ORDER BY server_name, server_id`, b.args...)
		if err != nil {
			return err
		}
		extra = map[string]any{"totals": totals}
	}
	return respond(h, w, r, rq, "available-updates", availableCols, fetch, extra)
}

// ---------------------------------------------------------------------
// Processing history: jobs

// JobRow is one job without its params, result or output (those can be
// large; GET /jobs/{id} has them).
type JobRow struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	ServerID    int64      `json:"server_id"`
	ServerName  string     `json:"server_name"`
	RequestedBy string     `json:"requested_by"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
	// WaitSeconds is time spent queued; DurationSeconds is run time.
	// Both are null until the job reaches that point.
	WaitSeconds     *float64 `json:"wait_seconds"`
	DurationSeconds *float64 `json:"duration_seconds"`
	Error           string   `json:"error"`
}

var jobCols = []column[JobRow]{
	{"id", func(j JobRow) string { return fmtInt(j.ID) }},
	{"kind", func(j JobRow) string { return j.Kind }},
	{"status", func(j JobRow) string { return j.Status }},
	{"server_id", func(j JobRow) string { return fmtInt(j.ServerID) }},
	{"server_name", func(j JobRow) string { return j.ServerName }},
	{"requested_by", func(j JobRow) string { return j.RequestedBy }},
	{"created_at", func(j JobRow) string { return fmtTime(j.CreatedAt) }},
	{"started_at", func(j JobRow) string { return fmtTimePtr(j.StartedAt) }},
	{"finished_at", func(j JobRow) string { return fmtTimePtr(j.FinishedAt) }},
	{"wait_seconds", func(j JobRow) string { return fmtFloatPtr(j.WaitSeconds) }},
	{"duration_seconds", func(j JobRow) string { return fmtFloatPtr(j.DurationSeconds) }},
	{"error", func(j JobRow) string { return j.Error }},
}

func (h *Handler) jobFilter(rq *request) (*sqlb, error) {
	serverID, err := rq.q.id("server_id")
	if err != nil {
		return nil, err
	}
	var b sqlb
	b.servers("j.server_id", rq)
	if serverID != nil {
		b.add("j.server_id = " + b.arg(*serverID))
	}
	b.timeRange("j.created_at", rq)
	b.eq("j.kind", rq.q.str("kind"))
	b.eq("j.status", rq.q.str("status"))
	b.eq("j.requested_by", rq.q.str("requested_by"))
	return &b, nil
}

func (h *Handler) jobs(w http.ResponseWriter, r *http.Request, rq *request) error {
	if _, err := h.jobFilter(rq); err != nil {
		return err
	}
	fetch := func(ctx context.Context, limit, offset int) ([]JobRow, error) {
		b, _ := h.jobFilter(rq)
		sql := `SELECT j.id, j.kind, j.status, j.server_id, s.name, j.requested_by,
				j.created_at, j.started_at, j.finished_at,
				EXTRACT(EPOCH FROM j.started_at - j.created_at)::float8,
				EXTRACT(EPOCH FROM j.finished_at - j.started_at)::float8,
				j.error
			FROM jobs j JOIN servers s ON s.id = j.server_id` + b.sql() +
			" ORDER BY j.id DESC" + b.page(limit, offset)
		return query[JobRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "jobs", jobCols, fetch, nil)
}

// JobSummaryRow counts jobs per UTC day, kind and status.
type JobSummaryRow struct {
	Day                string   `json:"day"` // YYYY-MM-DD (UTC)
	Kind               string   `json:"kind"`
	Status             string   `json:"status"`
	Count              int64    `json:"count"`
	AvgDurationSeconds *float64 `json:"avg_duration_seconds"`
	MaxDurationSeconds *float64 `json:"max_duration_seconds"`
}

var jobSummaryCols = []column[JobSummaryRow]{
	{"day", func(j JobSummaryRow) string { return j.Day }},
	{"kind", func(j JobSummaryRow) string { return j.Kind }},
	{"status", func(j JobSummaryRow) string { return j.Status }},
	{"count", func(j JobSummaryRow) string { return fmtInt(j.Count) }},
	{"avg_duration_seconds", func(j JobSummaryRow) string { return fmtFloatPtr(j.AvgDurationSeconds) }},
	{"max_duration_seconds", func(j JobSummaryRow) string { return fmtFloatPtr(j.MaxDurationSeconds) }},
}

func (h *Handler) jobsSummary(w http.ResponseWriter, r *http.Request, rq *request) error {
	if _, err := h.jobFilter(rq); err != nil {
		return err
	}
	fetch := func(ctx context.Context, limit, offset int) ([]JobSummaryRow, error) {
		b, _ := h.jobFilter(rq)
		// Days are UTC so every viewer, whatever their time zone, sees
		// the same buckets.
		sql := `SELECT to_char(j.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, j.kind, j.status,
				count(*),
				avg(EXTRACT(EPOCH FROM j.finished_at - j.started_at))::float8,
				max(EXTRACT(EPOCH FROM j.finished_at - j.started_at))::float8
			FROM jobs j` + b.sql() + `
			GROUP BY 1, 2, 3 ORDER BY 1 DESC, 2, 3` + b.page(limit, offset)
		return query[JobSummaryRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "jobs-summary", jobSummaryCols, fetch, nil)
}

// ---------------------------------------------------------------------
// Processing history: deployment runs

// DeploymentRow is one deployment run with per-server outcome counts.
// For a group-scoped caller, the run is listed when it touched at least
// one of their servers, and the counts include only those servers.
type DeploymentRow struct {
	ID              int64      `json:"id"`
	PlanName        string     `json:"plan_name"`
	Status          string     `json:"status"`
	StartedBy       string     `json:"started_by"`
	CreatedAt       time.Time  `json:"created_at"`
	StartedAt       *time.Time `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at"`
	DurationSeconds *float64   `json:"duration_seconds"`
	Servers         int64      `json:"servers"`
	Done            int64      `json:"done"`
	Failed          int64      `json:"failed"`
	Skipped         int64      `json:"skipped"`
	InProgress      int64      `json:"in_progress"`
	Rebooted        int64      `json:"rebooted"`
	Reverted        int64      `json:"reverted"`
	Error           string     `json:"error"`
}

var deploymentCols = []column[DeploymentRow]{
	{"id", func(d DeploymentRow) string { return fmtInt(d.ID) }},
	{"plan_name", func(d DeploymentRow) string { return d.PlanName }},
	{"status", func(d DeploymentRow) string { return d.Status }},
	{"started_by", func(d DeploymentRow) string { return d.StartedBy }},
	{"created_at", func(d DeploymentRow) string { return fmtTime(d.CreatedAt) }},
	{"started_at", func(d DeploymentRow) string { return fmtTimePtr(d.StartedAt) }},
	{"finished_at", func(d DeploymentRow) string { return fmtTimePtr(d.FinishedAt) }},
	{"duration_seconds", func(d DeploymentRow) string { return fmtFloatPtr(d.DurationSeconds) }},
	{"servers", func(d DeploymentRow) string { return fmtInt(d.Servers) }},
	{"done", func(d DeploymentRow) string { return fmtInt(d.Done) }},
	{"failed", func(d DeploymentRow) string { return fmtInt(d.Failed) }},
	{"skipped", func(d DeploymentRow) string { return fmtInt(d.Skipped) }},
	{"in_progress", func(d DeploymentRow) string { return fmtInt(d.InProgress) }},
	{"rebooted", func(d DeploymentRow) string { return fmtInt(d.Rebooted) }},
	{"reverted", func(d DeploymentRow) string { return fmtInt(d.Reverted) }},
	{"error", func(d DeploymentRow) string { return d.Error }},
}

func (h *Handler) deployments(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]DeploymentRow, error) {
		// Inner filter: which deployment_servers rows count (RBAC scope
		// and group filter). Outer filter: which runs are listed.
		var b sqlb
		b.servers("ds.server_id", rq)
		inner := b.sql()
		var outer []string
		if rq.since != nil {
			outer = append(outer, "d.created_at >= "+b.arg(*rq.since))
		}
		if rq.until != nil {
			outer = append(outer, "d.created_at < "+b.arg(*rq.until))
		}
		if st := rq.q.str("status"); st != "" {
			outer = append(outer, "d.status = "+b.arg(st))
		}
		if sb := rq.q.str("started_by"); sb != "" {
			outer = append(outer, "d.started_by = "+b.arg(sb))
		}
		// With a scope or group filter, a run that touched none of
		// the selected servers is not listed at all.
		if rq.scope != nil || rq.groupID != nil {
			outer = append(outer, "c.servers > 0")
		}
		where := ""
		if len(outer) > 0 {
			where = " WHERE " + strings.Join(outer, " AND ")
		}
		// Stages are deploy.Stage values: done/failed/skipped are final,
		// anything else is still in progress.
		sql := `SELECT d.id, COALESCE(d.plan->>'name', ''), d.status, d.started_by,
				d.created_at, d.started_at, d.finished_at,
				EXTRACT(EPOCH FROM d.finished_at - d.started_at)::float8,
				COALESCE(c.servers, 0), COALESCE(c.done, 0), COALESCE(c.failed, 0),
				COALESCE(c.skipped, 0), COALESCE(c.in_progress, 0),
				COALESCE(c.rebooted, 0), COALESCE(c.reverted, 0), d.error
			FROM deployments d
			LEFT JOIN LATERAL (
				SELECT count(*) AS servers,
					count(*) FILTER (WHERE ds.stage = 'done') AS done,
					count(*) FILTER (WHERE ds.stage = 'failed') AS failed,
					count(*) FILTER (WHERE ds.stage = 'skipped') AS skipped,
					count(*) FILTER (WHERE ds.stage NOT IN ('done', 'failed', 'skipped')) AS in_progress,
					count(*) FILTER (WHERE ds.rebooted) AS rebooted,
					count(*) FILTER (WHERE ds.reverted) AS reverted
				FROM deployment_servers ds` + andWhere(inner, "ds.deployment_id = d.id") + `
			) c ON true` + where + " ORDER BY d.id DESC" + b.page(limit, offset)
		return query[DeploymentRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "deployments", deploymentCols, fetch, nil)
}

// andWhere adds cond to a " WHERE ..." clause (or starts one).
func andWhere(where, cond string) string {
	if where == "" {
		return " WHERE " + cond
	}
	return where + " AND " + cond
}

// ---------------------------------------------------------------------
// User activity (audit log), global admin only

// ActivityRow is one audit entry.
type ActivityRow struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Target  string          `json:"target"`
	Details json.RawMessage `json:"details"`
}

var activityCols = []column[ActivityRow]{
	{"id", func(a ActivityRow) string { return fmtInt(a.ID) }},
	{"at", func(a ActivityRow) string { return fmtTime(a.At) }},
	{"actor", func(a ActivityRow) string { return a.Actor }},
	{"action", func(a ActivityRow) string { return a.Action }},
	{"target", func(a ActivityRow) string { return a.Target }},
	{"details", func(a ActivityRow) string { return fmtJSON(a.Details) }},
}

// activityFilter: actor and target match exactly; action matches exactly,
// or as a prefix when it ends in "*" ("job.*" = every job action).
func activityFilter(rq *request) *sqlb {
	var b sqlb
	b.timeRange("at", rq)
	b.eq("actor", rq.q.str("actor"))
	b.eq("target", rq.q.str("target"))
	if a := rq.q.str("action"); strings.HasSuffix(a, "*") {
		b.add("action LIKE " + b.arg(escapeLike(strings.TrimSuffix(a, "*"))+"%"))
	} else {
		b.eq("action", a)
	}
	return &b
}

func (h *Handler) userActivity(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]ActivityRow, error) {
		b := activityFilter(rq)
		sql := "SELECT id, at, actor, action, target, details FROM audit_log" + b.sql() +
			" ORDER BY id DESC" + b.page(limit, offset)
		return query[ActivityRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "user-activity", activityCols, fetch, nil)
}

// ActivitySummaryRow counts one actor's uses of one action.
type ActivitySummaryRow struct {
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Count  int64     `json:"count"`
	First  time.Time `json:"first_at"`
	Last   time.Time `json:"last_at"`
}

var activitySummaryCols = []column[ActivitySummaryRow]{
	{"actor", func(a ActivitySummaryRow) string { return a.Actor }},
	{"action", func(a ActivitySummaryRow) string { return a.Action }},
	{"count", func(a ActivitySummaryRow) string { return fmtInt(a.Count) }},
	{"first_at", func(a ActivitySummaryRow) string { return fmtTime(a.First) }},
	{"last_at", func(a ActivitySummaryRow) string { return fmtTime(a.Last) }},
}

func (h *Handler) userActivitySummary(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]ActivitySummaryRow, error) {
		b := activityFilter(rq)
		sql := "SELECT actor, action, count(*), min(at), max(at) FROM audit_log" + b.sql() +
			" GROUP BY actor, action ORDER BY actor, count(*) DESC, action" + b.page(limit, offset)
		return query[ActivitySummaryRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "user-activity-summary", activitySummaryCols, fetch, nil)
}

// ---------------------------------------------------------------------
// Compliance

// ComplianceRow is one server's patch compliance against the thresholds
// given in the query (see compliance).
type ComplianceRow struct {
	ServerID        int64      `json:"server_id"`
	ServerName      string     `json:"server_name"`
	OSFamily        string     `json:"os_family"`
	OSName          string     `json:"os_name"`
	LastScanAt      *time.Time `json:"last_scan_at"`
	LastScanStatus  string     `json:"last_scan_status"`
	PendingUpdates  int64      `json:"pending_updates"`
	SecurityUpdates int64      `json:"security_updates"`
	RebootRequired  bool       `json:"reboot_required"`
	// Computed in Go from the thresholds (db:"-" keeps them out of the
	// positional row scan).
	ScanAgeHours *float64 `json:"scan_age_hours" db:"-"`
	Compliant    bool     `json:"compliant" db:"-"`
	Reasons      []string `json:"reasons" db:"-"` // why not compliant; empty when compliant
}

var complianceCols = []column[ComplianceRow]{
	{"server_id", func(c ComplianceRow) string { return fmtInt(c.ServerID) }},
	{"server_name", func(c ComplianceRow) string { return c.ServerName }},
	{"os_family", func(c ComplianceRow) string { return c.OSFamily }},
	{"os_name", func(c ComplianceRow) string { return c.OSName }},
	{"last_scan_at", func(c ComplianceRow) string { return fmtTimePtr(c.LastScanAt) }},
	{"last_scan_status", func(c ComplianceRow) string { return c.LastScanStatus }},
	{"scan_age_hours", func(c ComplianceRow) string { return fmtFloatPtr(c.ScanAgeHours) }},
	{"pending_updates", func(c ComplianceRow) string { return fmtInt(c.PendingUpdates) }},
	{"security_updates", func(c ComplianceRow) string { return fmtInt(c.SecurityUpdates) }},
	{"reboot_required", func(c ComplianceRow) string { return fmtBool(c.RebootRequired) }},
	{"compliant", func(c ComplianceRow) string { return fmtBool(c.Compliant) }},
	{"reasons", func(c ComplianceRow) string { return strings.Join(c.Reasons, "; ") }},
}

// ComplianceRules are the thresholds a server must meet.
type ComplianceRules struct {
	MaxScanAgeHours float64 `json:"max_scan_age_hours"` // default 24
	MaxSecurity     int64   `json:"max_security"`       // pending security updates allowed, default 0
	MaxPending      int64   `json:"max_pending"`        // all pending updates allowed; -1 (default) = no limit
	AllowReboot     bool    `json:"allow_reboot_pending"`
}

// Evaluate fills ScanAgeHours, Compliant and Reasons.
//
// A failed last scan is non-compliant even when the age looks fresh:
// SaveScanError also stamps last_scan_at, and the inventory we hold is
// older than that stamp, so we cannot vouch for the server.
func (c *ComplianceRow) Evaluate(rules ComplianceRules, now time.Time) {
	c.Reasons = []string{}
	if c.LastScanAt == nil {
		c.Reasons = append(c.Reasons, "never scanned")
	} else {
		age := now.Sub(*c.LastScanAt).Hours()
		c.ScanAgeHours = &age
		if age > rules.MaxScanAgeHours {
			c.Reasons = append(c.Reasons, fmt.Sprintf("last scan %.0fh ago (max %gh)", age, rules.MaxScanAgeHours))
		}
		if c.LastScanStatus == "error" {
			c.Reasons = append(c.Reasons, "last scan failed")
		}
	}
	if c.SecurityUpdates > rules.MaxSecurity {
		c.Reasons = append(c.Reasons, fmt.Sprintf("%d security updates pending (max %d)", c.SecurityUpdates, rules.MaxSecurity))
	}
	if rules.MaxPending >= 0 && c.PendingUpdates > rules.MaxPending {
		c.Reasons = append(c.Reasons, fmt.Sprintf("%d updates pending (max %d)", c.PendingUpdates, rules.MaxPending))
	}
	if c.RebootRequired && !rules.AllowReboot {
		c.Reasons = append(c.Reasons, "reboot required")
	}
	c.Compliant = len(c.Reasons) == 0
}

func (h *Handler) compliance(w http.ResponseWriter, r *http.Request, rq *request) error {
	var (
		rules ComplianceRules
		err   error
	)
	if rules.MaxScanAgeHours, err = rq.q.num("max_scan_age_hours", 24, 0, 24*3650); err != nil {
		return err
	}
	ms, err := rq.q.num("max_security", 0, 0, 1e9)
	if err != nil {
		return err
	}
	mp, err := rq.q.num("max_pending", -1, -1, 1e9)
	if err != nil {
		return err
	}
	rules.MaxSecurity, rules.MaxPending = int64(ms), int64(mp)
	if rules.AllowReboot, err = rq.q.boolean("allow_reboot_pending", false); err != nil {
		return err
	}
	var only *bool
	if v := rq.q.str("compliant"); v != "" {
		b, err := rq.q.boolean("compliant", false)
		if err != nil {
			return err
		}
		only = &b
	}

	// Compliance is computed in Go (it depends on "now" and on the
	// thresholds), so we load every server in scope, evaluate, filter,
	// and page in memory. Even a few thousand servers is a small list.
	var b sqlb
	b.servers("s.id", rq)
	b.eq("s.os_family", rq.q.str("os_family"))
	b.like("s.name", rq.q.str("q"))
	all, err := query[ComplianceRow](r.Context(), h.DB, `
		SELECT s.id, s.name, s.os_family, s.os_name, s.last_scan_at, s.last_scan_status,
			s.pending_updates, s.security_updates, s.reboot_required
		FROM servers s`+b.sql()+` ORDER BY s.name, s.id`, b.args...)
	if err != nil {
		return err
	}
	now := h.now()
	rows := all[:0]
	var nOK, nBad int
	for _, c := range all {
		c.Evaluate(rules, now)
		if c.Compliant {
			nOK++
		} else {
			nBad++
		}
		if only == nil || *only == c.Compliant {
			rows = append(rows, c)
		}
	}
	fetch := func(_ context.Context, limit, offset int) ([]ComplianceRow, error) {
		if offset >= len(rows) {
			return nil, nil
		}
		return rows[offset:min(len(rows), offset+limit)], nil
	}
	extra := map[string]any{"rules": rules, "summary": map[string]int{
		"servers": nOK + nBad, "compliant": nOK, "noncompliant": nBad}}
	return respond(h, w, r, rq, "compliance", complianceCols, fetch, extra)
}
