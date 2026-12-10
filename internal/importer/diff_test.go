package importer

import (
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func ptr[T any](v T) *T { return &v }

func byKey(items []Item) map[string]Item {
	m := map[string]Item{}
	for _, it := range items {
		if _, ok := m[it.Key]; !ok { // first wins (later duplicates are conflicts)
			m[it.Key] = it
		}
	}
	return m
}

func TestDiff(t *testing.T) {
	st := State{
		Servers: []model.Server{
			{ID: 1, Name: "web01", Address: "10.0.0.1", Tags: []string{"x"}},
			{ID: 2, Name: "db01", Address: "10.0.0.2"},
			{ID: 3, Name: "linked", Address: "10.0.0.3"},
			{ID: 4, Name: "dupA", Address: "10.0.0.9"},
			{ID: 5, Name: "dupB", Address: "10.0.0.9"},
			{ID: 6, Name: "other", Address: "10.0.0.6"},
			{ID: 7, Name: "gone", Address: "10.0.0.7"},
			{ID: 8, Name: "reused", Address: "10.0.0.8"},
			{ID: 9, Name: "custom", Address: "custom.corp"}, // admin edited both after import
		},
		Links: []Link{
			{ServerID: 3, Origin: "aws", ExternalID: "i-3", SourceID: ptr(int64(9)), Name: "linked", Address: "10.0.0.3"},
			{ServerID: 9, Origin: "aws", ExternalID: "i-9", SourceID: ptr(int64(9)), Name: "orig", Address: "10.5.5.5"},
			{ServerID: 7, Origin: "aws", ExternalID: "i-7", SourceID: ptr(int64(9))},
			{ServerID: 8, Origin: "aws", ExternalID: "i-old", SourceID: ptr(int64(9))},
		},
		Groups:      []model.Group{{ID: 50, Name: "Web"}},
		Credentials: []model.Credential{{ID: 1, Name: "linux-admin"}},
	}
	c := func(id, name, addr string) Candidate {
		return Candidate{Key: id, Origin: "aws", SourceID: id, Name: name, Address: addr}
	}
	cands := []Candidate{
		c("i-new", "new01", "10.0.1.1"),
		{Key: "i-1", Origin: "aws", SourceID: "i-1", Name: "WEB01", Address: "10.0.0.1", Tags: []string{"X"}}, // address+name match, tag case-insensitive
		{Key: "i-2", Origin: "aws", SourceID: "i-2", Name: "db01", Address: "10.0.0.2", Tags: []string{"prod"}, Groups: []string{"web"}},
		c("i-3", "renamed", "10.0.3.3"),   // link wins; server still has the reported values -> follow
		c("i-9", "orig2", "10.5.5.6"),     // link wins, but the admin's edits are kept
		c("i-dup", "z", "10.0.0.9"),       // two servers share the address
		c("i-mix", "other", "10.0.0.2"),   // address says db01, name says other
		c("i-new2", "reused", "10.9.9.9"), // name matches a server linked to another instance
		c("i-new", "again", "10.0.1.2"),   // duplicate key
		{Key: "bad", Origin: "aws", SourceID: "bad", Transports: []string{"telnet"}},
		{Key: "i-2b", Origin: "aws", SourceID: "i-2b", Address: "10.0.0.2"}, // second claim on server 2
	}
	items, missing := Diff(cands, st, ptr(int64(9)))
	m := byKey(items)
	want := map[string]Status{
		"i-new": StatusNew, "i-1": StatusUnchanged, "i-2": StatusUpdate, "i-3": StatusUpdate,
		"i-dup": StatusConflict, "i-mix": StatusConflict, "i-new2": StatusConflict, "bad": StatusInvalid, "i-2b": StatusConflict, "i-9": StatusUnchanged,
	}
	for k, w := range want {
		if m[k].Status != w {
			t.Errorf("%s: status %s (%s), want %s", k, m[k].Status, m[k].Reason, w)
		}
	}
	if items[8].Status != StatusConflict || !strings.Contains(items[8].Reason, "duplicate") {
		t.Errorf("duplicate key: %+v", items[8])
	}
	if it := m["i-1"]; it.MatchedBy != "address" || *it.ServerID != 1 {
		t.Errorf("i-1: %+v", it)
	}
	if it := m["i-2"]; len(it.Changes) != 2 { // +prod tag, +Web group
		t.Errorf("i-2 changes: %+v", it.Changes)
	}
	if it := m["i-3"]; it.MatchedBy != "source_id" || len(it.Changes) != 2 || it.Changes[0].Field != "name" {
		t.Errorf("i-3: %+v", it)
	}
	if len(missing) != 2 { // i-7 and i-old are linked to source 9 but not reported
		t.Errorf("missing: %+v", missing)
	}

	// No scope (CSV): nothing is "missing".
	if _, miss := Diff(cands, st, nil); len(miss) != 0 {
		t.Errorf("csv missing: %+v", miss)
	}
	s := Summarize(items, missing)
	if s.New != 1 || s.Conflict != 5 || s.Invalid != 1 || s.Missing != 2 || s.Total != 11 {
		t.Errorf("summary %+v", s)
	}
}

func TestDiffWarnsUnknownGroupAndCredential(t *testing.T) {
	items, _ := Diff([]Candidate{{Key: "a", Origin: "csv", SourceID: "a", Name: "a", Groups: []string{"nope"}, Credential: "missing"}}, State{}, nil)
	if items[0].Status != StatusInvalid || !strings.Contains(items[0].Reason, "credential") {
		t.Errorf("%+v", items[0])
	}
	items, _ = Diff([]Candidate{{Key: "a", Origin: "csv", SourceID: "a", Name: "a", Groups: []string{"nope"}}}, State{}, nil)
	if items[0].Status != StatusNew || len(items[0].Warnings) != 1 {
		t.Errorf("%+v", items[0])
	}
}

func TestSameAddress(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"10.0.0.1", "10.0.0.1", true},
		{"::ffff:10.0.0.1", "10.0.0.1", true},
		{"Host.Corp.", "host.corp", true},
		{"10.0.0.1", "host", false},
		{"", "", false},
	} {
		if got := sameAddress(c.a, c.b); got != c.want {
			t.Errorf("sameAddress(%q,%q)=%v", c.a, c.b, got)
		}
	}
}
