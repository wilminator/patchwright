// Package reports serves read-only reports under /api/v1/reports:
// current software versions, update history (as detected by Patchwright's
// own scans), available updates, processing history (jobs and deployment
// runs), user activity (the audit log) and patch compliance.
//
// Every report answers in JSON by default and as a CSV download with
// ?format=csv, so the same filters drive both the UI and spreadsheets.
//
// # Where the data comes from
//
// Reports read tables owned by several packages: store (servers, packages,
// updates, jobs, audit_log, package_history), catalog (app_statuses) and
// deploy (deployments, deployment_servers). Going through each package's
// Go API would mean loading whole objects (a deployment carries its frozen
// plan and every server's output) only to count them, and joining in Go.
// Reporting is exactly what SQL is good at, so this package runs its own
// read-only SELECTs against the shared pool. It never writes. The one
// exception is package history, whose query lives in store (history.go)
// next to the code that writes it; this package reaches it through the
// small History interface.
//
// # Access control
//
// Reports need the viewer role, globally or on at least one group. Users
// with only group-scoped roles see rows for servers in their groups and
// nothing else; asking for a group_id outside their groups returns 404,
// like GET /groups/{id}. The user-activity report exposes everyone's
// actions, so it needs a global admin, like GET /audit.
package reports

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// DB is the part of *pgxpool.Pool the reports need: plain queries.
// An interface so a pgx.Tx works too (tests can roll everything back).
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// History reads package_history. *store.PG implements it.
type History interface {
	ListPackageHistory(ctx context.Context, f store.HistoryFilter) ([]store.PackageChange, error)
}

// Handler serves the report endpoints.
type Handler struct {
	DB      DB
	History History
	Now     func() time.Time // defaults to time.Now; tests pin it
	Log     *slog.Logger
}

// Paging and export limits.
const (
	defaultLimit = 100
	maxLimit     = 5000
	// maxCSVRows caps a CSV export so one click cannot make the server
	// buffer millions of rows. A truncated export says so in the
	// X-Patchwright-Truncated response header; narrow the filters instead.
	maxCSVRows = 200000
)

// Routes registers the report endpoints under /api/v1/reports. Session
// and CSRF middleware are expected to wrap the mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	const p = "GET /api/v1/reports"
	viewer := func(f handlerFunc) http.Handler { return auth.RequireAny(model.RoleViewer, h.wrap(f)) }
	admin := func(f handlerFunc) http.Handler { return auth.Require(model.RoleAdmin, h.wrap(f)) }

	mux.Handle(p+"/software", viewer(h.software))
	mux.Handle(p+"/software/summary", viewer(h.softwareSummary))
	mux.Handle(p+"/discovery", viewer(h.discovery))
	mux.Handle(p+"/discovery/summary", viewer(h.discoverySummary))
	mux.Handle(p+"/update-history", viewer(h.updateHistory))
	mux.Handle(p+"/available-updates", viewer(h.availableUpdates))
	mux.Handle(p+"/jobs", viewer(h.jobs))
	mux.Handle(p+"/jobs/summary", viewer(h.jobsSummary))
	mux.Handle(p+"/deployments", viewer(h.deployments))
	mux.Handle(p+"/user-activity", admin(h.userActivity))
	mux.Handle(p+"/user-activity/summary", admin(h.userActivitySummary))
	mux.Handle(p+"/compliance", viewer(h.compliance))
	mux.Handle(p+"/misconfigurations", viewer(h.misconfiguration))
}

// handlerFunc returns its error so every report reports errors the same
// way (api.WriteErr: 400/404 for client mistakes, a logged 500 otherwise).
type handlerFunc func(w http.ResponseWriter, r *http.Request, rq *request) error

func (h *Handler) wrap(f handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.FromContext(r.Context()) // the Require wrapper guarantees it
		rq, err := h.parseRequest(r, p)
		if err == nil {
			err = f(w, r, rq)
		}
		if err != nil {
			api.WriteErr(w, err)
		}
	})
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// request holds what every report parses the same way.
type request struct {
	csv     bool
	limit   int
	offset  int
	scope   []int64 // RBAC: nil = every server; otherwise the caller's groups (maybe empty)
	groupID *int64
	since   *time.Time
	until   *time.Time
	q       params
}

// params wraps the query string with typed getters that collect errors.
type params struct{ r *http.Request }

func (u params) str(name string) string { return strings.TrimSpace(u.r.URL.Query().Get(name)) }

func (u params) id(name string) (*int64, error) {
	v := u.str(name)
	if v == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		return nil, api.BadRequest("invalid %s %q", name, v)
	}
	return &id, nil
}

func (u params) boolean(name string, def bool) (bool, error) {
	v := u.str(name)
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, api.BadRequest("invalid %s %q", name, v)
	}
	return b, nil
}

func (u params) num(name string, def, lo, hi float64) (float64, error) {
	v := u.str(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n < lo || n > hi {
		return 0, api.BadRequest("%s must be a number from %g to %g", name, lo, hi)
	}
	return n, nil
}

// timeParam accepts RFC 3339 ("2026-12-01T00:00:00Z") or a plain date
// ("2026-12-01", midnight UTC), because dates are what people type.
func (u params) time(name string) (*time.Time, error) {
	v := u.str(name)
	if v == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return &t, nil
		}
	}
	return nil, api.BadRequest("invalid %s %q: use RFC 3339 or YYYY-MM-DD", name, v)
}

func (h *Handler) parseRequest(r *http.Request, p auth.Principal) (*request, error) {
	u := params{r}
	rq := &request{q: u, scope: Scope(p)}
	switch f := u.str("format"); f {
	case "", "json":
	case "csv":
		rq.csv = true
	default:
		return nil, api.BadRequest("format must be json or csv")
	}
	rq.limit = defaultLimit
	if v := u.str("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			return nil, api.BadRequest("limit must be an integer from 1 to %d", maxLimit)
		}
		rq.limit = n
	}
	off, err := decodeCursor(u.str("cursor"))
	if err != nil {
		return nil, err
	}
	rq.offset = off
	if rq.groupID, err = u.id("group_id"); err != nil {
		return nil, err
	}
	// A group outside the caller's scope is reported as missing, so
	// group ids outside their scope cannot be probed.
	if rq.groupID != nil && rq.scope != nil && !slices.Contains(rq.scope, *rq.groupID) {
		return nil, api.NotFound("group not found")
	}
	if rq.since, err = u.time("since"); err != nil {
		return nil, err
	}
	if rq.until, err = u.time("until"); err != nil {
		return nil, err
	}
	return rq, nil
}

// Scope returns the groups whose servers p may read, or nil when p is a
// global viewer and may read every server. A non-nil empty slice means
// "no servers at all" and must never be treated like nil.
func Scope(p auth.Principal) []int64 {
	if p.Has(model.RoleViewer) {
		return nil
	}
	out := []int64{}
	for g, role := range p.GroupRoles {
		if role.Rank() >= model.RoleViewer.Rank() {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// Cursors are opaque base64 offsets. Reports sort by many different
// columns (server name, package name, day...), so keyset paging on id
// (as /jobs and /audit do) would not fit them all; an offset works with
// any ORDER BY. A row inserted while paging can shift a page by one, which
// is acceptable for reports; use ?format=csv for a consistent full export.
func encodeCursor(off int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(off)))
}

func decodeCursor(c string) (int, error) {
	if c == "" {
		return 0, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err == nil {
		if n, err := strconv.Atoi(string(b)); err == nil && n >= 0 {
			return n, nil
		}
	}
	return 0, api.BadRequest("invalid cursor")
}

// column is one report column: its name (JSON field and CSV header) and
// how to render a row's value as CSV text.
type column[T any] struct {
	name string
	val  func(T) string
}

// fetchFunc loads rows; limit 0 is never passed (CSV uses maxCSVRows+1).
type fetchFunc[T any] func(ctx context.Context, limit, offset int) ([]T, error)

// respond runs fetch and writes the result as JSON or CSV.
//
// JSON: {"items": [...], "next_cursor": "..."} plus any extra fields
// (totals, summaries). One row more than asked for is fetched to know
// whether another page exists without a COUNT(*) query.
//
// CSV: every matching row (up to maxCSVRows), header first, sent as a
// download named <name>-<date>.csv. extra is not included: a CSV holds
// one table.
func respond[T any](h *Handler, w http.ResponseWriter, r *http.Request, rq *request, name string,
	cols []column[T], fetch fetchFunc[T], extra map[string]any) error {
	if rq.csv {
		rows, err := fetch(r.Context(), maxCSVRows+1, 0)
		if err != nil {
			return err
		}
		if len(rows) > maxCSVRows {
			rows = rows[:maxCSVRows]
			w.Header().Set("X-Patchwright-Truncated", "true")
		}
		writeCSV(w, fmt.Sprintf("%s-%s.csv", name, h.now().UTC().Format("20060102")), cols, rows)
		return nil
	}
	rows, err := fetch(r.Context(), rq.limit+1, rq.offset)
	if err != nil {
		return err
	}
	next := ""
	if len(rows) > rq.limit {
		rows = rows[:rq.limit]
		next = encodeCursor(rq.offset + rq.limit)
	}
	if rows == nil {
		rows = []T{}
	}
	body := map[string]any{"items": rows, "next_cursor": next}
	for k, v := range extra {
		body[k] = v
	}
	api.WriteJSON(w, http.StatusOK, body)
	return nil
}

func writeCSV[T any](w http.ResponseWriter, filename string, cols []column[T], rows []T) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	rec := make([]string, len(cols))
	for i, c := range cols {
		rec[i] = c.name
	}
	_ = cw.Write(rec)
	for _, row := range rows {
		for i, c := range cols {
			rec[i] = csvSafe(c.val(row))
		}
		if err := cw.Write(rec); err != nil {
			return // client went away
		}
	}
	cw.Flush()
}

// csvSafe defuses "CSV injection": spreadsheet apps run a cell starting
// with = + - @ (or tab/CR) as a formula. Package names, job errors and
// audit details come from managed servers and users, so a hostile value
// like =HYPERLINK(...) must open as text. A leading apostrophe is the
// OWASP-recommended neutralizer. None of our own numbers or timestamps
// start with these characters, so they are unaffected.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV value formatters.
func fmtInt[N int | int64](n N) string { return strconv.FormatInt(int64(n), 10) }
func fmtBool(b bool) string            { return strconv.FormatBool(b) }
func fmtTime(t time.Time) string       { return t.UTC().Format(time.RFC3339) }
func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return fmtTime(*t)
}
func fmtFloatPtr(f *float64) string {
	if f == nil {
		return ""
	}
	return strconv.FormatFloat(*f, 'f', -1, 64)
}
func fmtIDPtr(id *int64) string {
	if id == nil {
		return ""
	}
	return fmtInt(*id)
}
func fmtJSON(b json.RawMessage) string { return string(b) }
