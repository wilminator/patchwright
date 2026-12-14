package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

func TestDeviceCodes(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	u, err := p.CreateUser(ctx, model.User{Username: "u", Source: "local", Roles: []model.Role{model.RoleViewer}}, "h")
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.CreateDeviceCode(ctx, model.DeviceCode{DeviceHash: "h1", UserCode: "BCDF-GHJK", ClientName: "pwctl", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil || d.Status != "pending" {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := p.CreateDeviceCode(ctx, model.DeviceCode{DeviceHash: "h2", UserCode: "BCDF-GHJK", ClientName: "x", ExpiresAt: time.Now().Add(time.Minute)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("clash: %v", err)
	}
	// The second poll sees the time of the first.
	first, _ := p.PollDeviceCode(ctx, "h1", time.Now())
	if first.LastPollAt != nil {
		t.Fatalf("first poll saw %v", first.LastPollAt)
	}
	second, err := p.PollDeviceCode(ctx, "h1", time.Now())
	if err != nil || second.LastPollAt == nil {
		t.Fatalf("second poll %+v %v", second, err)
	}
	if _, err := p.PollDeviceCode(ctx, "nope", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	got, err := p.LookupDeviceCode(ctx, "BCDF-GHJK")
	if err != nil || got.ClientName != "pwctl" {
		t.Fatalf("lookup %+v %v", got, err)
	}
	if _, err := p.ResolveDeviceCode(ctx, "ZZZZ-ZZZZ", u.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong code: %v", err)
	}
	r, err := p.ResolveDeviceCode(ctx, "BCDF-GHJK", u.ID, true)
	if err != nil || r.Status != "approved" || r.UserID == nil || *r.UserID != u.ID {
		t.Fatalf("approve %+v %v", r, err)
	}
	if _, err := p.ResolveDeviceCode(ctx, "BCDF-GHJK", u.ID, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolved twice: %v", err)
	}
	// An expired code cannot be approved.
	if _, err := p.CreateDeviceCode(ctx, model.DeviceCode{DeviceHash: "h3", UserCode: "NNNN-PPPP", ClientName: "x", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ResolveDeviceCode(ctx, "NNNN-PPPP", u.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if err := p.DeleteDeviceCode(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCLISessions(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	u, _ := p.CreateUser(ctx, model.User{Username: "u", Source: "local", Roles: []model.Role{model.RoleViewer}}, "h")
	now := time.Now()
	s, err := p.CreateCLISession(ctx, model.CLISession{UserID: u.ID, ClientName: "pwctl",
		AccessExpiresAt: now.Add(15 * time.Minute), RefreshExpiresAt: now.Add(24 * time.Hour), AbsoluteExpiresAt: now.Add(48 * time.Hour)}, "a1", "r1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.LookupCLIAccess(ctx, "a1"); err != nil || got.ID != s.ID || got.LastUsedAt == nil {
		t.Fatalf("lookup %+v %v", got, err)
	}
	if _, err := p.LookupCLIAccess(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}

	// Rotate: the new pair works, the old access token does not.
	r2, err := p.RotateCLISession(ctx, "r1", "a2", "r2", now.Add(15*time.Minute), now.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The sliding expiry never passes the absolute end.
	if r2.RefreshExpiresAt.After(r2.AbsoluteExpiresAt) {
		t.Fatalf("refresh expiry %v past absolute %v", r2.RefreshExpiresAt, r2.AbsoluteExpiresAt)
	}
	if _, err := p.LookupCLIAccess(ctx, "a1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old access token still works: %v", err)
	}
	if _, err := p.LookupCLIAccess(ctx, "a2"); err != nil {
		t.Fatal(err)
	}
	// Using the replaced refresh token again ends the session: even the
	// newest pair stops working.
	if _, err := p.RotateCLISession(ctx, "r1", "a3", "r3", now.Add(time.Hour), now.Add(time.Hour)); !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("reuse: %v", err)
	}
	if _, err := p.LookupCLIAccess(ctx, "a2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session survived reuse: %v", err)
	}
	if _, err := p.RotateCLISession(ctx, "r2", "a4", "r4", now.Add(time.Hour), now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rotate after reuse: %v", err)
	}

	// Expired access token, revoke, list, housekeeping.
	s2, _ := p.CreateCLISession(ctx, model.CLISession{UserID: u.ID, ClientName: "ci",
		AccessExpiresAt: now.Add(-time.Minute), RefreshExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(time.Hour)}, "b1", "q1")
	if _, err := p.LookupCLIAccess(ctx, "b1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired access: %v", err)
	}
	if _, err := p.RotateCLISession(ctx, "q1", "b2", "q2", now.Add(time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatalf("an expired access token can still be refreshed: %v", err)
	}
	if l, _ := p.ListCLISessions(ctx, u.ID); len(l) != 1 || l[0].ID != s2.ID {
		t.Fatalf("list %+v", l)
	}
	if err := p.DeleteCLISession(ctx, u.ID+1, s2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other user's: %v", err)
	}
	if err := p.DeleteCLISessionByRefresh(ctx, "q2"); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.ListCLISessions(ctx, u.ID); len(l) != 0 {
		t.Fatalf("after logout %+v", l)
	}
	if err := p.DeleteExpiredLogins(ctx); err != nil {
		t.Fatal(err)
	}
}
