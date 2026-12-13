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
	// Windows offers an update without a version: the KB stands for it.
	if d := byName(ds, "KB5034441"); d.Action != ActionInstall || d.From != "repo" {
		t.Errorf("offered KB: %+v", d)
	}
	ds = Evaluate([]Source{src("win", 1, Entry{Name: "KB5034441", Version: "KB5034441"})},
		[]model.Package{{Name: "KB5034441", Source: "hotfix"}}, nil, nil)
	if d := byName(ds, "KB5034441"); d.Action != ActionOK {
		t.Errorf("installed KB: %+v", d)
	}
}

func TestApplyHolds(t *testing.T) {
	ups := []model.Update{
		{Name: "nginx", CurrentVersion: "1.24.0", NewVersion: "1.26.0"},
		{Name: "curl", CurrentVersion: "1", NewVersion: "2", Security: true},
		{Name: "bash", CurrentVersion: "1", NewVersion: "2"},
	}
	holds := []Hold{{Name: "nginx", VersionGlob: "1.24.*"}}
	p, skipped := ApplyHolds(model.InstallParams{}, ups, holds, nil)
	if len(skipped) != 1 || skipped[0] != "nginx" || len(p.Packages) != 2 {
		t.Fatalf("got %v skipped %v", p.Packages, skipped)
	}
	p, skipped = ApplyHolds(model.InstallParams{SecurityOnly: true}, ups, []Hold{{Name: "curl"}}, nil)
	if len(p.Packages) != 0 || len(skipped) != 1 {
		t.Fatalf("security only with its only update held: %v %v", p.Packages, skipped)
	}
	p, skipped = ApplyHolds(model.InstallParams{Packages: []string{"nginx", "bash"}}, ups, holds, nil)
	if len(skipped) != 1 || len(p.Packages) != 1 || p.Packages[0] != "bash" {
		t.Fatalf("explicit list: %v %v", p.Packages, skipped)
	}
	// A hold on a version that is not involved changes nothing.
	same, sk := ApplyHolds(model.InstallParams{}, ups, []Hold{{Name: "nginx", VersionGlob: "2.*"}}, nil)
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

func srcKind(k Kind, name string, es ...Entry) Source {
	return Source{BaselineID: 2, Name: name, Rev: 1, Kind: k, Entries: es}
}

func TestMatchVersion(t *testing.T) {
	cases := []struct {
		spec, v string
		want    bool
	}{
		{"1.24.*", "1.24.3", true}, {"1.24.*", "1.25.0", false}, {"*", "", true},
		{"1.2", "1.2", true}, {">=1.2,<1.5", "1.4.9", true}, {">=1.2,<1.5", "1.5", false},
		{"<2", "1.9", true}, {">1.0", "1.0", false}, {"=3", "3", true},
	}
	for _, c := range cases {
		if got := MatchVersion(c.spec, c.v); got != c.want {
			t.Errorf("MatchVersion(%q,%q) = %v", c.spec, c.v, got)
		}
	}
	if err := ValidateEntries(KindDeny, []Entry{{Name: "a", Version: ">=1,<"}}); err == nil {
		t.Error("bad range accepted")
	}
	if err := ValidateEntries(KindMinimum, []Entry{{Name: "a", Version: "1.*"}}); err == nil {
		t.Error("pattern accepted as a floor")
	}
	if err := ValidateEntries(KindDeny, []Entry{{Name: "a", Version: "1.*"}, {Name: "a", Version: "2.*"}}); err != nil {
		t.Errorf("a deny list may name a package twice: %v", err)
	}
}

func TestPrecedence(t *testing.T) {
	installed := []model.Package{
		{Name: "openssl", Version: "3.0.1"}, {Name: "nginx", Version: "1.24.0"},
		{Name: "curl", Version: "8.0"}, {Name: "bad", Version: "2.1"}, {Name: "zlib", Version: "1.0"},
	}
	updates := []model.Update{
		{Name: "openssl", CurrentVersion: "3.0.1", NewVersion: "3.0.13"},
		{Name: "nginx", CurrentVersion: "1.24.0", NewVersion: "1.26.0"},
		{Name: "curl", CurrentVersion: "8.0", NewVersion: "8.7"},
		{Name: "zlib", CurrentVersion: "1.0", NewVersion: "1.1"},
	}
	holds := []Hold{{Name: "openssl"}, {Name: "nginx"}}
	ds := Evaluate([]Source{
		srcKind(KindMinimum, "min", Entry{Name: "openssl", Version: "3.0.5"}, Entry{Name: "nginx", Version: "1.20.0"}, Entry{Name: "zlib", Version: "1.5"}),
		srcKind(KindDeny, "deny", Entry{Name: "curl", Version: "8.7"}, Entry{Name: "bad", Version: "2.*"}),
		src("std", 1, Entry{Name: "curl", Version: "8.7"}),
	}, installed, updates, holds)

	// The minimum lifts the hold on openssl (3.0.1 < 3.0.5) and alerts.
	if d := byName(ds, "openssl"); d.Action != ActionInstall || !d.Alert || !strings.Contains(d.Notice, "lifted a hold") {
		t.Errorf("openssl: %+v", d)
	}
	// nginx already meets its floor, so the hold stands and nothing is needed.
	if d := byName(ds, "nginx"); d.Action != ActionOK {
		t.Errorf("nginx: %+v", d)
	}
	// Deny beats the standard baseline that wants the denied version.
	if d := byName(ds, "curl"); d.Action != ActionBlocked || !strings.Contains(d.Reason, "do-not-install") {
		t.Errorf("curl: %+v", d)
	}
	// A denied version that is installed and mentioned nowhere else.
	if d := byName(ds, "bad"); d.Action != ActionDenied || !d.Alert {
		t.Errorf("bad: %+v", d)
	}
	// The only offered version is below the floor: blocked with an alert.
	if d := byName(ds, "zlib"); d.Action != ActionBlocked || !d.Alert || !strings.Contains(d.Reason, "below the minimum") {
		t.Errorf("zlib: %+v", d)
	}
}

func TestMinimumResolvesToOfferedAndSkipsDenied(t *testing.T) {
	mins := srcKind(KindMinimum, "min", Entry{Name: "a", Version: "2.0"})
	ups := []model.Update{{Name: "a", CurrentVersion: "1.0", NewVersion: "2.5"}}
	inst := []model.Package{{Name: "a", Version: "1.0"}}
	if d := byName(Evaluate([]Source{mins}, inst, ups, nil), "a"); d.Action != ActionInstall {
		t.Errorf("offered 2.5 meets the floor: %+v", d)
	}
	deny := srcKind(KindDeny, "deny", Entry{Name: "a", Version: "2.5"})
	if d := byName(Evaluate([]Source{mins, deny}, inst, ups, nil), "a"); d.Action != ActionBlocked || !d.Alert {
		t.Errorf("offered version denied: %+v", d)
	}
	// Floor already met: nothing to do.
	if d := byName(Evaluate([]Source{mins}, []model.Package{{Name: "a", Version: "3.0"}}, ups, nil), "a"); d.Action != ActionOK {
		t.Errorf("met: %+v", d)
	}
}

func TestApplyHoldsDeny(t *testing.T) {
	ups := []model.Update{{Name: "curl", NewVersion: "8.7"}, {Name: "bash", NewVersion: "5.3"}}
	p, skipped := ApplyHolds(model.InstallParams{}, ups, nil, []denyRule{{Entry: Entry{Name: "curl", Version: "8.7"}}})
	if len(skipped) != 1 || len(p.Packages) != 1 || p.Packages[0] != "bash" {
		t.Fatalf("%v %v", p.Packages, skipped)
	}
}

func TestCacheDecisions(t *testing.T) {
	file := CacheFile{SHA256: sha64, Name: "curl_8.6_amd64.deb", Package: "curl", Version: "8.6", Arch: "amd64"}
	installed := []model.Package{{Name: "curl", Version: "8.5", Arch: "amd64"}}
	// The repositories already moved on to 8.7; the cache still has 8.6.
	ups := []model.Update{{Name: "curl", CurrentVersion: "8.5", NewVersion: "8.7", Arch: "amd64"}}
	s := src("web", 1, Entry{Name: "curl", Version: "8.6", Arch: "amd64"})
	s.Cached = []CacheFile{file}
	d := byName(Evaluate([]Source{s}, installed, ups, nil), "curl")
	if d.Action != ActionInstall || d.From != "cache" || d.File == nil || d.File.SHA256 != sha64 {
		t.Fatalf("repo_first falls back to the cache: %+v", d)
	}
	if got := installNames([]Decision{d}, ups); len(got) != 0 {
		t.Errorf("a cache install must not also be a repository install: %v", got)
	}
	// Without a cached copy the same situation is blocked.
	s.Cached = nil
	if d := byName(Evaluate([]Source{s}, installed, ups, nil), "curl"); d.Action != ActionBlocked || !strings.Contains(d.Reason, "patch cache") {
		t.Errorf("%+v", d)
	}
	// cache_only uses the cache even when the repositories offer the version.
	s.Cached, s.CacheMode = []CacheFile{file}, "cache_only"
	ups[0].NewVersion = "8.6"
	if d := byName(Evaluate([]Source{s}, installed, ups, nil), "curl"); d.From != "cache" {
		t.Errorf("cache_only: %+v", d)
	}
	s.Cached = nil
	if d := byName(Evaluate([]Source{s}, installed, ups, nil), "curl"); d.Action != ActionBlocked {
		t.Errorf("cache_only without a file: %+v", d)
	}
	// Repositories first when they offer the exact version.
	s.CacheMode, s.Cached = "repo_first", []CacheFile{file}
	if d := byName(Evaluate([]Source{s}, installed, ups, nil), "curl"); d.From != "repo" {
		t.Errorf("repo_first: %+v", d)
	}
}

const sha64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
