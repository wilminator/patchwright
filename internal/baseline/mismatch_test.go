package baseline

import (
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestEntryMarkers(t *testing.T) {
	ms := EntryMarkers([]Entry{
		{Name: "openssl", Version: "3.0.13-0ubuntu3.4~24.04"},
		{Name: "curl", Version: "8.5.0-2ubuntu10.6"},
		{Name: "bash", Version: "5.1-6+deb12u1"},
		{Name: "kernel", Version: "5.14.0-503.el9"},
		{Name: "x", Version: "2.0.1"},
		{Name: ReleaseEntry, Version: "2023.6.20250203"},
	})
	got := map[string]bool{}
	for _, m := range ms {
		got[m.Label()] = true
	}
	for _, want := range []string{"Ubuntu 24.04", "Debian 12", "RHEL-family 9"} {
		if !got[want] {
			t.Errorf("missing marker %q in %v", want, ms)
		}
	}
	if len(ms) != 3 {
		t.Errorf("markers = %v", ms)
	}
}

func TestProblems(t *testing.T) {
	ub24 := model.Server{Name: "prod", OSFamily: "linux", OSID: "ubuntu", OSVersion: "24.04", OSName: "Ubuntu 24.04 LTS"}
	ub26 := model.Server{Name: "test", OSFamily: "linux", OSID: "ubuntu", OSVersion: "26.04", OSName: "Ubuntu 26.04 LTS"}
	win := model.Server{Name: "dc", OSFamily: "windows", OSName: "Windows Server 2022"}
	entries := []Entry{{Name: "openssl", Version: "3.0.13-0ubuntu3.4~24.04"}}

	scoped := Baseline{Name: "web", OSFamily: "linux", OSRelease: "ubuntu 26.04"}
	if ps := Problems(scoped, nil, ub26); len(ps) != 0 {
		t.Errorf("matching release: %v", ps)
	}
	if ps := Problems(scoped, nil, ub24); len(ps) != 1 || ps[0].Code != "baseline_not_applicable" {
		t.Errorf("other release: %v", ps)
	}
	if ps := Problems(scoped, nil, win); len(ps) != 1 || ps[0].Code != "baseline_not_applicable" {
		t.Errorf("other family: %v", ps)
	}
	open := Baseline{Name: "web"}
	if ps := Problems(open, entries, ub24); len(ps) != 0 {
		t.Errorf("fitting entries: %v", ps)
	}
	if ps := Problems(open, entries, ub26); len(ps) != 1 || ps[0].Code != "baseline_entries_foreign" {
		t.Errorf("foreign entries: %v", ps)
	}
	if ps := Problems(open, entries, model.Server{Name: "new"}); len(ps) != 0 {
		t.Errorf("unscanned server: %v", ps)
	}
}
