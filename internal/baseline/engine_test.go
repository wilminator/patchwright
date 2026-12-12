package baseline

import (
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func src(name string, rev int, es ...Entry) Source {
	return Source{BaselineID: 1, Name: name, Rev: rev, Kind: KindStandard, Entries: es}
}

func byName(ds []Decision, n string) Decision {
	for _, d := range ds {
		if d.Name == n {
			return d
		}
	}
	return Decision{}
}

func TestEvaluate(t *testing.T) {
	installed := []model.Package{
		{Name: "nginx", Version: "1.24.0-1", Arch: "amd64"},
		{Name: "curl", Version: "8.5.0-2", Arch: "amd64"},
		{Name: "bash", Version: "5.2-9", Arch: "amd64"},
		{Name: "zlib", Version: "1.3-2", Arch: "amd64"},
		{Name: "openssl", Version: "3.0.1", Arch: "amd64"},
	}
	updates := []model.Update{
		{Name: "nginx", CurrentVersion: "1.24.0-1", NewVersion: "1.26.0-1", Arch: "amd64"},
		{Name: "curl", CurrentVersion: "8.5.0-2", NewVersion: "8.6.0-1", Arch: "amd64"},
		{Name: "openssl", CurrentVersion: "3.0.1", NewVersion: "3.0.13", Arch: "amd64"},
	}
	holds := []Hold{{Name: "nginx", VersionGlob: "1.24.*", Reason: "vendor module"}}
	ds := Evaluate([]Source{src("web", 7,
		Entry{Name: "nginx", Version: "1.26.0-1"},
		Entry{Name: "curl", Version: "8.6.0-1"},
		Entry{Name: "bash", Version: "5.2-9"},
		Entry{Name: "zlib", Version: "1.2-1"},
		Entry{Name: "openssl", Version: "3.0.12"},
		Entry{Name: "missing", Version: "1.0"},
	)}, installed, updates, holds)

	want := map[string]Action{
		"nginx": ActionHeld, "curl": ActionInstall, "bash": ActionOK,
		"zlib": ActionNewer, "openssl": ActionBlocked, "missing": ActionBlocked,
	}
	for n, a := range want {
		if got := byName(ds, n); got.Action != a {
			t.Errorf("%s: action %q, want %q (%s)", n, got.Action, a, got.Reason)
		}
	}
	if d := byName(ds, "nginx"); !strings.Contains(d.Reason, "vendor module") {
		t.Errorf("held reason lost: %q", d.Reason)
	}
	if d := byName(ds, "openssl"); !strings.Contains(d.Reason, "3.0.13") {
		t.Errorf("blocked reason should name the offered version: %q", d.Reason)
	}
	if n := len(Blocked(ds)); n != 2 {
		t.Errorf("blocked = %d, want 2", n)
	}
	if got := installNames(ds, updates); len(got) != 1 || got[0] != "curl" {
		t.Errorf("install names = %v", got)
	}
}

func TestEvaluateConflictAndKB(t *testing.T) {
	ds := Evaluate([]Source{
		src("a", 1, Entry{Name: "curl", Version: "1"}),
		src("b", 2, Entry{Name: "curl", Version: "2"}),
		src("win", 1, Entry{Name: "KB5034441", Version: "KB5034441"}),
	}, nil, []model.Update{{Name: "2024-01 Cumulative", KB: "KB5034441", NewVersion: ""}}, nil)
	if d := byName(ds, "curl"); d.Action != ActionBlocked || !strings.Contains(d.Reason, "disagree") {
		t.Errorf("conflict not reported: %+v", d)
	}
	// The update has an empty NewVersion, so the exact KB "version" cannot match.
	if d := byName(ds, "KB5034441"); d.Action != ActionBlocked {
		t.Errorf("KB with no version offered: %+v", d)
	}
}

func TestApplyHolds(t *testing.T) {
	ups := []model.Update{
		{Name: "nginx", CurrentVersion: "1.24.0", NewVersion: "1.26.0"},
		{Name: "curl", CurrentVersion: "1", NewVersion: "2", Security: true},
		{Name: "bash", CurrentVersion: "1", NewVersion: "2"},
	}
	holds := []Hold{{Name: "nginx", VersionGlob: "1.24.*"}}
	p, skipped := ApplyHolds(model.InstallParams{}, ups, holds)
	if len(skipped) != 1 || skipped[0] != "nginx" || len(p.Packages) != 2 {
		t.Fatalf("got %v skipped %v", p.Packages, skipped)
	}
	p, skipped = ApplyHolds(model.InstallParams{SecurityOnly: true}, ups, []Hold{{Name: "curl"}})
	if len(p.Packages) != 0 || len(skipped) != 1 {
		t.Fatalf("security only with its only update held: %v %v", p.Packages, skipped)
	}
	p, skipped = ApplyHolds(model.InstallParams{Packages: []string{"nginx", "bash"}}, ups, holds)
	if len(skipped) != 1 || len(p.Packages) != 1 || p.Packages[0] != "bash" {
		t.Fatalf("explicit list: %v %v", p.Packages, skipped)
	}
	// A hold on a version that is not involved changes nothing.
	same, sk := ApplyHolds(model.InstallParams{}, ups, []Hold{{Name: "nginx", VersionGlob: "2.*"}})
	if len(sk) != 0 || len(same.Packages) != 0 {
		t.Fatalf("unrelated hold changed the plan: %v %v", same.Packages, sk)
	}
}

func TestValidateEntries(t *testing.T) {
	if err := ValidateEntries(KindStandard, nil); err == nil {
		t.Error("empty accepted")
	}
	if err := ValidateEntries(KindStandard, []Entry{{Name: "a", Version: "1.*"}}); err == nil {
		t.Error("pattern accepted in standard")
	}
	if err := ValidateEntries(KindStandard, []Entry{{Name: "a", Version: "1"}, {Name: "A", Version: "2"}}); err == nil {
		t.Error("duplicate accepted")
	}
	if err := ValidateEntries(KindStandard, []Entry{{Name: " a ", Version: "1"}}); err != nil {
		t.Error(err)
	}
}

func TestEntriesFromUpdates(t *testing.T) {
	es := EntriesFromUpdates([]model.Update{
		{Name: "curl", NewVersion: "8.5", Arch: "amd64"},
		{Name: "curl", NewVersion: "8.6", Arch: "amd64"},
		{Name: "Cumulative", KB: "KB1", NewVersion: ""},
	})
	if len(es) != 2 || es[1].Name != "curl" || es[1].Version != "8.6" || es[0].Name != "KB1" {
		t.Fatalf("%+v", es)
	}
}
