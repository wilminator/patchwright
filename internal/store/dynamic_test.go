package store

import (
	"context"
	"slices"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestValidateRule(t *testing.T) {
	for _, ok := range []string{"tag:prod os:windows", "(web|db) -test", `name:"a b"`} {
		if err := ValidateRule(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "group:x", "a (b", "tag:a -group:b"} {
		if err := ValidateRule(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestDynamicGroups(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	web := mustServer(t, p, "web1")
	db := mustServer(t, p, "db1")

	rule := "web"
	g, err := p.CreateGroup(ctx, model.Group{Name: "webs", Rule: &rule})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.ServerIDs, []int64{web.ID}) {
		t.Fatalf("members = %v, want [%d]", g.ServerIDs, web.ID)
	}

	// A new matching server joins on its own; a retag moves one out.
	web2 := mustServer(t, p, "web2")
	got, _ := p.GetGroup(ctx, g.ID)
	if !slices.Equal(got.ServerIDs, []int64{web.ID, web2.ID}) {
		t.Fatalf("after create: %v", got.ServerIDs)
	}
	db.Tags = []string{"web"}
	if _, err := p.UpdateServer(ctx, db); err != nil {
		t.Fatal(err)
	}
	got, _ = p.GetGroup(ctx, g.ID)
	if len(got.ServerIDs) != 3 {
		t.Fatalf("after retag: %v", got.ServerIDs)
	}
	db.Tags = nil
	_, _ = p.UpdateServer(ctx, db)
	got, _ = p.GetGroup(ctx, g.ID)
	if len(got.ServerIDs) != 2 {
		t.Fatalf("after untag: %v", got.ServerIDs)
	}

	// Saving a server with the group in its group_ids does not pin it.
	db.GroupIDs = []int64{g.ID}
	s, _ := p.UpdateServer(ctx, db)
	if len(s.GroupIDs) != 0 {
		t.Fatalf("dynamic group pinned a server: %v", s.GroupIDs)
	}

	// Changing the rule recomputes; clearing it keeps the members as a fixed list.
	rule = "db"
	g.Rule = &rule
	got, err = p.UpdateGroup(ctx, g)
	if err != nil || !slices.Equal(got.ServerIDs, []int64{db.ID}) {
		t.Fatalf("rule change: %v %v", got.ServerIDs, err)
	}
	got.Rule = nil
	got, err = p.UpdateGroup(ctx, got)
	if err != nil || got.Rule != nil || !slices.Equal(got.ServerIDs, []int64{db.ID}) {
		t.Fatalf("to fixed: %+v %v", got, err)
	}
	mustServer(t, p, "db2")
	got, _ = p.GetGroup(ctx, g.ID)
	if len(got.ServerIDs) != 1 {
		t.Fatalf("fixed group changed: %v", got.ServerIDs)
	}
}

func TestSavedSearches(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	s, err := p.CreateSavedSearch(ctx, SavedSearch{Name: "Prod Linux", Query: "tag:prod os:linux", CreatedBy: "mike"})
	if err != nil || s.ID == 0 {
		t.Fatal(s, err)
	}
	_, err = p.CreateSavedSearch(ctx, SavedSearch{Name: "Prod Linux", Query: "x"})
	wantErr(t, err, ErrConflict)
	list, _ := p.ListSavedSearches(ctx)
	if len(list) != 1 || list[0].Query != "tag:prod os:linux" {
		t.Fatalf("%+v", list)
	}
	if err := p.DeleteSavedSearch(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	wantErr(t, p.DeleteSavedSearch(ctx, s.ID), ErrNotFound)
}
