package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

func TestJobDiagnosticsAndStatusFilter(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	s := mustServer(t, p, "web1")
	mk := func(st model.JobStatus) model.Job {
		j, err := p.CreateJob(ctx, model.Job{Kind: model.JobScan, ServerID: s.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.MarkJobRunning(ctx, j.ID); err != nil {
			t.Fatal(err)
		}
		if err := p.FinishJob(ctx, j.ID, st, nil, "e"); err != nil {
			t.Fatal(err)
		}
		return j
	}
	ok, bad, inc := mk(model.JobSucceeded), mk(model.JobFailed), mk(model.JobIncomplete)
	got, _, err := p.ListJobs(ctx, JobFilter{Statuses: []model.JobStatus{model.JobFailed, model.JobIncomplete}})
	if err != nil || len(got) != 2 {
		t.Fatalf("statuses: %v %v", got, err)
	}
	future := time.Now().Add(time.Hour)
	if got, _, _ := p.ListJobs(ctx, JobFilter{FinishedAfter: &future}); len(got) != 0 {
		t.Fatalf("finished_after: %v", got)
	}

	if _, _, err := p.GetJobDiagnostics(ctx, bad.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := p.SaveJobDiagnostics(ctx, bad.ID, []byte(`{"events":"x"}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveJobDiagnostics(ctx, bad.ID, []byte(`{"events":"y"}`)); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveJobDiagnostics(ctx, inc.ID, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if d, _, err := p.GetJobDiagnostics(ctx, bad.ID); err != nil || string(d) != `{"events": "y"}` {
		t.Fatalf("%s %v", d, err)
	}
	if n, err := p.DeleteJobDiagnosticsBefore(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("early purge: %d %v", n, err)
	}
	if n, err := p.DeleteJobDiagnosticsBefore(ctx, future); err != nil || n != 2 {
		t.Fatalf("purge: %d %v", n, err)
	}
	_ = ok
}

func TestAPITokens(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	u, err := p.CreateUser(ctx, model.User{Username: "u", Source: "local", Roles: []model.Role{model.RoleOperator}}, "h")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := p.CreateAPIToken(ctx, model.APIToken{UserID: u.ID, Name: "lab", LastChars: "abcd",
		Scopes: []string{model.ScopeBundlesRead}, ExpiresAt: time.Now().Add(time.Hour)}, "hash1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.LookupAPIToken(ctx, "hash1")
	if err != nil || got.ID != tok.ID || got.LastUsedAt == nil || got.Scopes[0] != model.ScopeBundlesRead {
		t.Fatalf("lookup %+v %v", got, err)
	}
	if _, err := p.LookupAPIToken(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := p.CreateAPIToken(ctx, model.APIToken{UserID: u.ID, Name: "old", LastChars: "zzzz",
		Scopes: []string{"bundles:read"}, ExpiresAt: time.Now().Add(-time.Hour)}, "hash2"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.LookupAPIToken(ctx, "hash2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if l, _ := p.ListAPITokens(ctx, u.ID); len(l) != 2 {
		t.Fatalf("list %v", l)
	}
	if err := p.DeleteAPIToken(ctx, u.ID+1, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other's: %v", err)
	}
	if err := p.DeleteAPIToken(ctx, u.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
}
