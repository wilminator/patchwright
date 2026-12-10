package store

import (
	"context"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.2.10", "1.2.9", 1},
		{"1.0~rc1", "1.0", -1},
		{"1:1.0", "2.0", 1},
		{"2.35-0ubuntu3.4", "2.35-0ubuntu3.10", -1},
		{"5.14.0-362.el9", "5.14.0-70.el9", 1},
		{"1.0a", "1.0", 1},
		{"1.01", "1.1", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestPackageHistory(t *testing.T) {
	p := newTestPG(t)
	ctx := context.Background()
	s := mustServer(t, p, "web1")
	pk := func(name, ver, arch string) model.Package {
		return model.Package{Name: name, Version: ver, Arch: arch, Source: "rpm"}
	}
	first := ScanResult{OSFamily: "linux", OSID: "rhel", OSName: "RHEL", OSVersion: "9.3", Driver: "dnf",
		Packages: []model.Package{pk("openssl", "3.0.7", "x86_64"), pk("kernel", "5.14.0-362", "x86_64"),
			pk("curl", "7.76", "x86_64"), pk("zlib", "1.2.13", "x86_64")}}
	if err := p.SaveScanResult(ctx, s.ID, first); err != nil {
		t.Fatal(err)
	}
	h, err := p.ListPackageHistory(ctx, HistoryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 1 || h[0].Change != ChangeBaseline || h[0].NewVersion != "4" || h[0].ServerName != "web1" {
		t.Fatalf("first scan should record one baseline row, got %+v", h)
	}

	// The second scan runs inside an install job: changes are credited to it.
	job, err := p.CreateJob(ctx, model.Job{Kind: model.JobInstall, ServerID: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.MarkJobRunning(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	second := first
	second.OSVersion = "9.4"
	second.Packages = []model.Package{
		pk("openssl", "3.0.8", "x86_64"),     // upgraded
		pk("kernel", "5.14.0-362", "x86_64"), // kept
		pk("kernel", "5.14.0-427", "x86_64"), // installed next to it
		pk("zlib", "1.2.11", "x86_64"),       // downgraded
		pk("jq", "1.6", "x86_64"),            // installed
		// curl removed
	}
	if err := p.SaveScanResult(ctx, s.ID, second); err != nil {
		t.Fatal(err)
	}
	h, err = p.ListPackageHistory(ctx, HistoryFilter{ServerID: &s.ID})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PackageChange{}
	for _, c := range h {
		got[c.Change+" "+c.Name] = c
		if c.Change != ChangeBaseline && (c.JobID == nil || *c.JobID != job.ID) {
			t.Errorf("%s %s: job_id %v, want %d", c.Change, c.Name, c.JobID, job.ID)
		}
	}
	want := map[string][2]string{
		"upgraded openssl":   {"3.0.7", "3.0.8"},
		"installed kernel":   {"", "5.14.0-427"},
		"downgraded zlib":    {"1.2.13", "1.2.11"},
		"installed jq":       {"", "1.6"},
		"removed curl":       {"7.76", ""},
		"os_changed os":      {"RHEL 9.3", "RHEL 9.4"},
		"baseline inventory": {"", "4"},
	}
	if len(got) != len(want) || len(h) != len(want) {
		t.Fatalf("got %d rows %+v, want %v", len(h), got, want)
	}
	for k, v := range want {
		c, ok := got[k]
		if !ok || c.OldVersion != v[0] || c.NewVersion != v[1] {
			t.Errorf("%s: got %+v, want %v", k, c, v)
		}
	}

	// An identical rescan records nothing; filters work.
	if err := p.SaveScanResult(WithJobID(ctx, job.ID), s.ID, second); err != nil {
		t.Fatal(err)
	}
	if h2, _ := p.ListPackageHistory(ctx, HistoryFilter{}); len(h2) != len(want) {
		t.Fatalf("identical rescan added rows: %d", len(h2))
	}
	if h2, _ := p.ListPackageHistory(ctx, HistoryFilter{Query: "ssl"}); len(h2) != 1 {
		t.Fatalf("query filter: %+v", h2)
	}
	if h2, _ := p.ListPackageHistory(ctx, HistoryFilter{Scope: []int64{}}); len(h2) != 0 {
		t.Fatalf("empty scope must match nothing: %+v", h2)
	}
	if h2, _ := p.ListPackageHistory(ctx, HistoryFilter{Limit: 2, Offset: 1}); len(h2) != 2 || h2[0].ID != h[1].ID {
		t.Fatalf("paging: %+v", h2)
	}
}
