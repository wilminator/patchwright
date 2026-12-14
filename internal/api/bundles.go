package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/bundle"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// bundleStatuses are the job outcomes an error bundle exists for.
var bundleStatuses = []model.JobStatus{model.JobFailed, model.JobIncomplete}

// BundleRetention returns how many days bundles are kept (0 = forever).
func (a *API) bundleRetention(r *http.Request) time.Duration {
	if a.bundleDays == nil {
		return 0
	}
	days := a.bundleDays(r.Context())
	return time.Duration(days) * 24 * time.Hour
}

// bundleItem is one entry of GET /error-bundles.
type bundleItem struct {
	JobID       int64      `json:"job_id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	ServerID    int64      `json:"server_id"`
	ServerName  string     `json:"server_name"`
	Error       string     `json:"error"`
	FinishedAt  *time.Time `json:"finished_at"`
	ExpiresAt   *time.Time `json:"expires_at"` // nil = kept forever
	DownloadURL string     `json:"download_url"`
}

// listBundles handles GET /error-bundles: failed and incomplete jobs, newest
// first, each with the URL of its bundle. `since` (RFC 3339) keeps only jobs
// that finished after it, which lets a poller ask for "what is new".
func (a *API) listBundles(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	f := store.JobFilter{Cursor: r.URL.Query().Get("cursor"), Statuses: bundleStatuses}
	var err error
	if f.ServerID, err = queryID(r, "server_id"); err != nil {
		return err
	}
	if f.Limit, err = queryInt(r, "limit", 50, 1, 500); err != nil {
		return err
	}
	if s := r.URL.Query().Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return BadRequest("since must be an RFC 3339 time")
		}
		f.FinishedAfter = &t
	}
	keep := a.bundleRetention(r)
	if keep > 0 {
		cut := time.Now().Add(-keep)
		if f.FinishedAfter == nil || f.FinishedAfter.Before(cut) {
			f.FinishedAfter = &cut
		}
	}
	visible, all, err := a.visibleServerIDs(r.Context(), p, model.RoleOperator)
	if err != nil {
		return err
	}
	if f.ServerID != nil && !all && !visible[*f.ServerID] {
		return NotFound("server not found")
	}
	jobs, next, err := a.st.ListJobs(r.Context(), f)
	if err != nil {
		return err
	}
	names := map[int64]string{}
	if srvs, err := a.st.ListServers(r.Context(), store.ServerFilter{}); err == nil {
		for _, s := range srvs {
			names[s.ID] = s.Name
		}
	}
	items := make([]bundleItem, 0, len(jobs))
	for _, j := range jobs {
		if (!all && !visible[j.ServerID]) || !slices.Contains(bundleStatuses, j.Status) {
			continue
		}
		it := bundleItem{
			JobID: j.ID, Kind: string(j.Kind), Status: string(j.Status), ServerID: j.ServerID,
			ServerName: names[j.ServerID], Error: j.Error, FinishedAt: j.FinishedAt,
			DownloadURL: fmt.Sprintf("/api/v1/error-bundles/%d", j.ID),
		}
		if keep > 0 && j.FinishedAt != nil {
			t := j.FinishedAt.Add(keep)
			it.ExpiresAt = &t
		}
		items = append(items, it)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next})
	return nil
}

// diagnoser is implemented by jobs.Runner.
type diagnoser interface {
	Diagnose(ctx context.Context, jobID int64) error
}

// getBundle handles GET /error-bundles/{id}: the zip for one job.
// `?refresh=true` first reads the server's logs again, for a post-mortem
// done some time after the failure.
func (a *API) getBundle(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	j, err := a.jobFor(r.Context(), p, id, model.RoleOperator)
	if err != nil {
		return err
	}
	if j.Status != model.JobFailed && j.Status != model.JobIncomplete {
		return &Error{http.StatusConflict, "conflict", fmt.Sprintf("job %d is %s; bundles exist only for failed or incomplete jobs", id, j.Status)}
	}
	if keep := a.bundleRetention(r); keep > 0 && j.FinishedAt != nil && time.Since(*j.FinishedAt) > keep {
		return &Error{http.StatusGone, "gone", fmt.Sprintf("job %d finished more than %d days ago; its bundle has expired", id, int(keep.Hours()/24))}
	}
	refresh := r.URL.Query().Get("refresh") == "true"
	if d, ok := a.jobs.(diagnoser); ok && refresh {
		if err := d.Diagnose(r.Context(), id); err != nil {
			a.log.Warn("api: refresh diagnostics", "job", id, "err", err)
		}
	}
	var diag *bundle.Diagnostics
	if raw, _, err := a.st.GetJobDiagnostics(r.Context(), id); err == nil {
		var d bundle.Diagnostics
		if json.Unmarshal(raw, &d) == nil {
			diag = &d
		}
	}
	srv, _ := a.st.GetServer(r.Context(), j.ServerID) // zero value when gone
	zb, err := bundle.Build(bundle.Input{Job: j, Server: srv, Diagnostics: diag})
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "job.bundle_download", fmt.Sprintf("job:%d", id), map[string]any{"server_id": j.ServerID, "refresh": refresh})
	name := strings.NewReplacer(" ", "_", "/", "_", `"`, "_", `\`, "_", "\r", "_", "\n", "_", ";", "_").Replace(fmt.Sprintf("patchwright-job-%d-%s.zip", id, srv.Name))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(zb)))
	_, _ = w.Write(zb)
	return nil
}
