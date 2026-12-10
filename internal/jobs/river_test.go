package jobs

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
)

// TestRiverEndToEnd runs real River against Postgres (our own job table is
// still the in-memory fake): enqueue -> worker runs -> cancel a running job.
func TestRiverEndToEnd(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := RunMigrations(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM river_job`); err != nil {
		t.Fatal(err)
	}

	h := newHarness(t, nil)
	cfg := h.r.cfg
	cfg.Pool, cfg.Workers = pool, 2
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	r.Register("slow", func(ctx context.Context, _ model.Job, _ *Env) (any, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer r.Stop(context.Background())

	j, err := r.Enqueue(ctx, model.Job{Kind: model.JobScan, ServerID: 1, RequestedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, h.st, j.ID, model.JobSucceeded)

	slow, err := r.Enqueue(ctx, model.Job{Kind: "slow", ServerID: 1})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if _, err := r.Cancel(ctx, slow.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, h.st, slow.ID, model.JobCancelled)
	if _, err := r.Cancel(ctx, slow.ID); err == nil {
		t.Fatal("cancelling a finished job should fail")
	}
}

func waitStatus(t *testing.T, st *memStore, id int64, want model.JobStatus) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if st.job(id).Status == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %d: status %s, want %s (err %q)", id, st.job(id).Status, want, st.job(id).Error)
}
