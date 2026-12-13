package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

var jobStatuses = []model.JobStatus{model.JobQueued, model.JobRunning, model.JobSucceeded, model.JobIncomplete, model.JobFailed, model.JobCancelled}

// listJobs handles GET /jobs. For group-scoped users the page is filtered
// after loading, because store.JobFilter has no server-set filter yet; a
// page can therefore come back shorter than limit while next_cursor still
// points further on. Clients must follow next_cursor, not count items.
func (a *API) listJobs(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	f := store.JobFilter{Cursor: r.URL.Query().Get("cursor")}
	var err error
	if f.ServerID, err = queryID(r, "server_id"); err != nil {
		return err
	}
	if st := model.JobStatus(r.URL.Query().Get("status")); st != "" {
		if !slices.Contains(jobStatuses, st) {
			return BadRequest("invalid status %q", st)
		}
		f.Status = st
	}
	if f.Limit, err = queryInt(r, "limit", 50, 1, 500); err != nil {
		return err
	}
	visible, all, err := a.visibleServerIDs(r.Context(), p, model.RoleViewer)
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
	out := make([]model.Job, 0, len(jobs))
	for _, j := range jobs {
		if all || visible[j.ServerID] {
			j.Output = "" // lists never carry output (docs/api.md)
			out = append(out, j)
		}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next})
	return nil
}

// jobFor loads a job and checks role on its server. A job whose server was
// deleted is visible only to global roles.
func (a *API) jobFor(ctx context.Context, p auth.Principal, id int64, role model.Role) (model.Job, error) {
	j, err := a.st.GetJob(ctx, id)
	if err != nil {
		return j, err
	}
	if p.Has(role) {
		return j, nil
	}
	if _, err := a.serverFor(ctx, p, j.ServerID, role); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return model.Job{}, NotFound("job not found")
		}
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusNotFound {
			return model.Job{}, NotFound("job not found")
		}
		return model.Job{}, err
	}
	return j, nil
}

func (a *API) getJob(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	j, err := a.jobFor(r.Context(), p, id, model.RoleViewer)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, j)
	return nil
}

func (a *API) cancelJob(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	j, err := a.jobFor(r.Context(), p, id, model.RoleOperator)
	if err != nil {
		return err
	}
	updated, err := a.jobs.Cancel(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return &Error{http.StatusConflict, "conflict", fmt.Sprintf("job %d has already finished", id)}
		}
		return err
	}
	a.audit(r.Context(), p, "job.cancel", fmt.Sprintf("job:%d", id), map[string]any{"server_id": j.ServerID, "kind": j.Kind})
	WriteJSON(w, http.StatusOK, updated)
	return nil
}
