package reports

import (
	"context"
	"net/http"
	"time"
)

// ---------------------------------------------------------------------
// Discovered applications (internal/discovery): executables and libraries
// found by walking servers' file systems, whether or not a package manager
// or installer owns them.

// DiscoveryRow is one found file.
type DiscoveryRow struct {
	ServerID    int64      `json:"server_id"`
	ServerName  string     `json:"server_name"`
	OSFamily    string     `json:"os_family"`
	Name        string     `json:"name"`
	Category    string     `json:"category"`
	Path        string     `json:"path"`
	Version     string     `json:"version"`
	SHA256      string     `json:"sha256"`
	SizeBytes   int64      `json:"size_bytes"`
	ModifiedAt  *time.Time `json:"modified_at"`
	ManagedBy   string     `json:"managed_by"`
	ManagedName string     `json:"managed_name"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
}

var discoveryCols = []column[DiscoveryRow]{
	{"server_id", func(r DiscoveryRow) string { return fmtInt(r.ServerID) }},
	{"server_name", func(r DiscoveryRow) string { return r.ServerName }},
	{"os_family", func(r DiscoveryRow) string { return r.OSFamily }},
	{"name", func(r DiscoveryRow) string { return r.Name }},
	{"category", func(r DiscoveryRow) string { return r.Category }},
	{"path", func(r DiscoveryRow) string { return r.Path }},
	{"version", func(r DiscoveryRow) string { return r.Version }},
	{"sha256", func(r DiscoveryRow) string { return r.SHA256 }},
	{"size_bytes", func(r DiscoveryRow) string { return fmtInt(r.SizeBytes) }},
	{"modified_at", func(r DiscoveryRow) string { return fmtTimePtr(r.ModifiedAt) }},
	{"managed_by", func(r DiscoveryRow) string { return r.ManagedBy }},
	{"managed_name", func(r DiscoveryRow) string { return r.ManagedName }},
	{"first_seen", func(r DiscoveryRow) string { return fmtTime(r.FirstSeen) }},
	{"last_seen", func(r DiscoveryRow) string { return fmtTime(r.LastSeen) }},
}

const discoveryFrom = `
	FROM discovery_findings f
	JOIN discovery_definitions d ON d.id = f.definition_id
	JOIN servers s ON s.id = f.server_id`

// discoveryFilters applies the filters both discovery reports share.
// managed: "none" (not managed by a package manager or installer),
// "managed" (anything else) or one exact managed_by value.
func discoveryFilters(b *sqlb, rq *request) error {
	serverID, err := rq.q.id("server_id")
	if err != nil {
		return err
	}
	defID, err := rq.q.id("definition_id")
	if err != nil {
		return err
	}
	b.servers("f.server_id", rq)
	if serverID != nil {
		b.add("f.server_id = " + b.arg(*serverID))
	}
	if defID != nil {
		b.add("f.definition_id = " + b.arg(*defID))
	}
	b.eq("s.os_family", rq.q.str("os_family"))
	if q := rq.q.str("q"); q != "" {
		ph := b.arg("%" + escapeLike(q) + "%")
		b.add("(d.name ILIKE " + ph + " OR f.path ILIKE " + ph + " OR f.version ILIKE " + ph + ")")
	}
	switch m := rq.q.str("managed"); m {
	case "":
	case "managed":
		b.add("f.managed_by <> 'none'")
	default:
		b.add("f.managed_by = " + b.arg(m))
	}
	return nil
}

func (h *Handler) discovery(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]DiscoveryRow, error) {
		var b sqlb
		if err := discoveryFilters(&b, rq); err != nil {
			return nil, err
		}
		sql := `SELECT f.server_id, s.name, s.os_family, d.name, d.category, f.path, f.version, f.sha256,
			f.size_bytes, f.modified_at, f.managed_by, f.managed_name, f.first_seen, f.last_seen` +
			discoveryFrom + b.sql() + ` ORDER BY d.name, s.name, f.path` + b.page(limit, offset)
		return query[DiscoveryRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "discovered-apps", discoveryCols, fetch, nil)
}

// DiscoverySummaryRow counts instances of one found program version.
type DiscoverySummaryRow struct {
	Name      string `json:"name"`
	Category  string `json:"category"`
	Version   string `json:"version"`
	Servers   int64  `json:"servers"`
	Instances int64  `json:"instances"`
	Unmanaged int64  `json:"unmanaged"`
}

var discoverySummaryCols = []column[DiscoverySummaryRow]{
	{"name", func(r DiscoverySummaryRow) string { return r.Name }},
	{"category", func(r DiscoverySummaryRow) string { return r.Category }},
	{"version", func(r DiscoverySummaryRow) string { return r.Version }},
	{"servers", func(r DiscoverySummaryRow) string { return fmtInt(r.Servers) }},
	{"instances", func(r DiscoverySummaryRow) string { return fmtInt(r.Instances) }},
	{"unmanaged", func(r DiscoverySummaryRow) string { return fmtInt(r.Unmanaged) }},
}

func (h *Handler) discoverySummary(w http.ResponseWriter, r *http.Request, rq *request) error {
	fetch := func(ctx context.Context, limit, offset int) ([]DiscoverySummaryRow, error) {
		var b sqlb
		if err := discoveryFilters(&b, rq); err != nil {
			return nil, err
		}
		sql := `SELECT d.name, d.category, f.version, count(DISTINCT f.server_id) AS servers,
			count(*) AS instances, count(*) FILTER (WHERE f.managed_by = 'none') AS unmanaged` +
			discoveryFrom + b.sql() + ` GROUP BY d.name, d.category, f.version
			ORDER BY d.name, f.version DESC` + b.page(limit, offset)
		return query[DiscoverySummaryRow](ctx, h.DB, sql, b.args...)
	}
	return respond(h, w, r, rq, "discovered-apps-summary", discoverySummaryCols, fetch, nil)
}
