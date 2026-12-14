package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wilminator/patchwright/internal/model"
)

// jobListCols omits output: job logs can be megabytes and lists don't show
// them. GetJob adds output separately.
const jobListCols = `id, kind, server_id, status, params, result, error, requested_by,
	created_at, started_at, finished_at, progress`

func scanJob(row pgx.Row, withOutput bool) (model.Job, error) {
	var (
		j                        model.Job
		params, result, progress []byte
	)
	dest := []any{&j.ID, &j.Kind, &j.ServerID, &j.Status, &params, &result, &j.Error,
		&j.RequestedBy, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &progress}
	if withOutput {
		dest = append(dest, &j.Output)
	}
	if err := row.Scan(dest...); err != nil {
		return j, mapErr(err)
	}
	j.Params, j.Result = params, result
	if len(progress) > 0 {
		var jp model.JobProgress
		if json.Unmarshal(progress, &jp) == nil {
			j.Progress = &jp
		}
	}
	return j, nil
}

// CreateJob inserts a queued job.
//
// The per-server rule "at most one queued/running mutating job" (anything
// but scan) is enforced here. Checking and inserting must be atomic, or two
// concurrent requests could both see "no active job" and both insert. We
// get atomicity by locking the server row with SELECT ... FOR UPDATE: a
// second CreateJob for the same server waits until the first commits, then
// sees its job. (A partial unique index in the schema backs this up.)
func (p *PG) CreateJob(ctx context.Context, j model.Job) (model.Job, error) {
	if j.Status == "" {
		j.Status = model.JobQueued
	}
	var out model.Job
	err := p.inTx(ctx, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM servers WHERE id = $1 FOR UPDATE`, j.ServerID).Scan(&one); err != nil {
			return mapErr(err)
		}
		if j.Kind != model.JobScan {
			var busy bool
			err := tx.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM jobs WHERE server_id = $1
					AND status IN ('queued', 'running') AND kind <> 'scan')`, j.ServerID).Scan(&busy)
			if err != nil {
				return err
			}
			if busy {
				return fmt.Errorf("%w: server %d already has an active job", ErrConflict, j.ServerID)
			}
		}
		var err error
		out, err = scanJob(tx.QueryRow(ctx, `
			INSERT INTO jobs (kind, server_id, status, params, requested_by)
			VALUES ($1, $2, $3, $4, $5)
			RETURNING `+jobListCols,
			j.Kind, j.ServerID, j.Status, jsonArg(j.Params), j.RequestedBy), false)
		return err
	})
	return out, err
}

// GetJob returns one job including its full output.
func (p *PG) GetJob(ctx context.Context, id int64) (model.Job, error) {
	return scanJob(p.pool.QueryRow(ctx, `SELECT `+jobListCols+`, output FROM jobs WHERE id = $1`, id), true)
}

// ListJobs returns jobs newest first, without output. nextCursor is ""
// on the last page.
func (p *PG) ListJobs(ctx context.Context, f JobFilter) ([]model.Job, string, error) {
	after, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := pageSize(f.Limit, 50)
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
	if f.ServerID != nil {
		where = append(where, "server_id = "+arg(*f.ServerID))
	}
	if len(f.Statuses) > 0 {
		where = append(where, "status = ANY("+arg(f.Statuses)+")")
	} else if f.Status != "" {
		where = append(where, "status = "+arg(f.Status))
	}
	if f.FinishedAfter != nil {
		where = append(where, "finished_at > "+arg(*f.FinishedAfter))
	}
	q := `SELECT ` + jobListCols + ` FROM jobs`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	// Fetch one extra row: if it exists there is another page.
	q += " ORDER BY id DESC LIMIT " + arg(limit+1)

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := []model.Job{}
	for rows.Next() {
		j, err := scanJob(rows, false)
		if err != nil {
			return nil, "", err
		}
		out = append(out, j)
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

// MarkJobRunning moves a job to running and stamps started_at.
//
// It is idempotent for an already-running job (River may retry a worker
// that crashed mid-job). For a finished or cancelled job it returns
// ErrConflict, which tells the worker "don't run this".
func (p *PG) MarkJobRunning(ctx context.Context, id int64) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE jobs SET status = 'running', started_at = COALESCE(started_at, now())
		WHERE id = $1 AND status IN ('queued', 'running')`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return p.jobMissingOrConflict(ctx, id)
	}
	return nil
}

// AppendJobOutput appends a chunk of command output. Workers call it as
// output streams in, so a user watching the job sees progress.
func (p *PG) AppendJobOutput(ctx context.Context, id int64, chunk string) error {
	return expectOne(p.pool.Exec(ctx, `UPDATE jobs SET output = output || $2 WHERE id = $1`, id, chunk))
}

// SetJobProgress replaces the job's live progress.
func (p *PG) SetJobProgress(ctx context.Context, id int64, jp model.JobProgress) error {
	b, err := json.Marshal(jp)
	if err != nil {
		return err
	}
	return expectOne(p.pool.Exec(ctx, `UPDATE jobs SET progress = $2 WHERE id = $1`, id, b))
}

// GetJobProgress returns the job's progress, or nil if it has none.
func (p *PG) GetJobProgress(ctx context.Context, id int64) (*model.JobProgress, error) {
	var b []byte
	if err := p.pool.QueryRow(ctx, `SELECT progress FROM jobs WHERE id = $1`, id).Scan(&b); err != nil {
		return nil, mapErr(err)
	}
	if len(b) == 0 {
		return nil, nil
	}
	var jp model.JobProgress
	if err := json.Unmarshal(b, &jp); err != nil {
		return nil, err
	}
	return &jp, nil
}

// FinishJob records a terminal status. Only a queued or running job can be
// finished: the first terminal status wins, so a worker completing after a
// user cancelled the job cannot overwrite "cancelled". In that case it
// returns ErrConflict.
func (p *PG) FinishJob(ctx context.Context, id int64, status model.JobStatus, result []byte, errMsg string) error {
	if !status.Finished() {
		return fmt.Errorf("store: FinishJob: %q is not a terminal status", status)
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE jobs SET status = $2, result = $3, error = $4, finished_at = now()
		WHERE id = $1 AND status IN ('queued', 'running')`, id, status, jsonArg(result), errMsg)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return p.jobMissingOrConflict(ctx, id)
	}
	return nil
}

// jobMissingOrConflict tells "no such job" apart from "job is in the wrong
// state" after a conditional UPDATE matched nothing.
func (p *PG) jobMissingOrConflict(ctx context.Context, id int64) error {
	var status string
	if err := p.pool.QueryRow(ctx, `SELECT status FROM jobs WHERE id = $1`, id).Scan(&status); err != nil {
		return mapErr(err)
	}
	return fmt.Errorf("%w: job %d is %s", ErrConflict, id, status)
}

// SaveJobDiagnostics stores (or replaces) what was captured when a job failed.
func (p *PG) SaveJobDiagnostics(ctx context.Context, jobID int64, data []byte) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO job_diagnostics (job_id, data) VALUES ($1, $2)
		ON CONFLICT (job_id) DO UPDATE SET data = EXCLUDED.data, collected_at = now()`, jobID, data)
	return mapErr(err)
}

// GetJobDiagnostics returns what SaveJobDiagnostics stored, or ErrNotFound.
func (p *PG) GetJobDiagnostics(ctx context.Context, jobID int64) ([]byte, time.Time, error) {
	var (
		data []byte
		at   time.Time
	)
	err := p.pool.QueryRow(ctx, `SELECT data, collected_at FROM job_diagnostics WHERE job_id = $1`, jobID).Scan(&data, &at)
	return data, at, mapErr(err)
}

// DeleteJobDiagnosticsBefore drops captures of jobs that finished before t
// and returns how many it removed. Long-expired API keys go with them.
func (p *PG) DeleteJobDiagnosticsBefore(ctx context.Context, t time.Time) (int64, error) {
	tag, err := p.pool.Exec(ctx, `
		DELETE FROM job_diagnostics d USING jobs j
		WHERE j.id = d.job_id AND j.finished_at < $1`, t)
	if err != nil {
		return 0, err
	}
	_, _ = p.pool.Exec(ctx, `DELETE FROM api_keys WHERE expires_at < now() - interval '30 days'`)
	return tag.RowsAffected(), nil
}
