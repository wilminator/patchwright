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

func TestAPIKeys(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	u, err := p.CreateUser(ctx, model.User{Username: "svc:lab", Source: "service", Roles: []model.Role{model.RoleOperator}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if u.Source != "service" {
		t.Fatalf("source %q", u.Source)
	}
	if _, err := p.CreateUser(ctx, model.User{Username: "adm", Source: "local", Roles: []model.Role{model.RoleAdmin, model.RoleServiceAdmin}}, "h"); err != nil {
		t.Fatalf("service_admin role rejected: %v", err)
	}
	k, err := p.CreateAPIKey(ctx, model.APIKey{ServiceAccountID: u.ID, Name: "lab", LastChars: "abcd", CreatedBy: "adm",
		Scopes: []string{"error-bundles:read"}, ExpiresAt: time.Now().Add(time.Hour)}, "hash1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.LookupAPIKey(ctx, "hash1")
	if err != nil || got.ID != k.ID || got.LastUsedAt == nil || got.Scopes[0] != "error-bundles:read" {
		t.Fatalf("lookup %+v %v", got, err)
	}
	if _, err := p.LookupAPIKey(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := p.CreateAPIKey(ctx, model.APIKey{ServiceAccountID: u.ID, Name: "old", LastChars: "zzzz", CreatedBy: "adm",
		Scopes: []string{"all:read"}, ExpiresAt: time.Now().Add(-time.Hour)}, "hash2"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.LookupAPIKey(ctx, "hash2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if l, _ := p.ListAPIKeys(ctx, u.ID); len(l) != 2 {
		t.Fatalf("list %v", l)
	}
	if err := p.DeleteAPIKey(ctx, u.ID+99, k.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other account's: %v", err)
	}
	if err := p.DeleteAPIKey(ctx, u.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	// Deleting the account removes its keys.
	if err := p.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ListAPIKeys(ctx, 0); len(l) != 0 {
		t.Fatalf("keys survive account: %v", l)
	}
}
