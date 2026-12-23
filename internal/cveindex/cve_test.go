package cveindex

import (
	"github.com/wilminator/patchwright/internal/model"
	"os"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/repoindex"
)

func TestV5AndMerge(t *testing.T) {
	c, err := ParseV5(strings.NewReader(`{"cveMetadata":{"cveId":"CVE-2024-1","datePublished":"2024-01-01"},
"containers":{"cna":{"descriptions":[{"lang":"en","value":"bad bug"}],"metrics":[{"cvssV3_1":{"baseScore":7.5}}]}}}`))
	if err != nil || c.ID != "CVE-2024-1" || c.CVSS != 7.5 || c.Description != "bad bug" {
		t.Fatalf("%+v %v", c, err)
	}
	m := Merge(c, CVE{ID: "CVE-2024-1", KEV: true}, CVE{ID: "CVE-2024-2", CVSS: 5})
	if !m["CVE-2024-1"].KEV || m["CVE-2024-1"].CVSS != 7.5 || len(m) != 2 {
		t.Fatalf("%+v", m)
	}
}

func TestV5ScoreInADP(t *testing.T) {
	c, err := ParseV5(strings.NewReader(`{"cveMetadata":{"cveId":"CVE-1"},"containers":{"cna":{"metrics":[{"other":{"content":{}}}]},
"adp":[{"metrics":[{"cvssV3_1":{"baseScore":10}}]}]}}`))
	if err != nil || c.CVSS != 10 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestOSVMatch(t *testing.T) {
	fx, err := ParseOSV(strings.NewReader(`{"id":"USN-1-1","related":["CVE-2024-9"],
"affected":[{"package":{"name":"openssl-src","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0.13-0ubuntu3.5"}]}],
"ecosystem_specific":{"binaries":[{"binary_name":"openssl","binary_version":"3.0.13-0ubuntu3.5"}]}}]}`), "Ubuntu:24.04:LTS")
	if err != nil || len(fx) != 1 || fx[0].Package != "openssl" {
		t.Fatalf("%+v %v", fx, err)
	}
	got := MatchDeb([]repoindex.InstalledPackage{{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"}}, fx)
	if len(got) != 1 || got[0].FixedIn != "3.0.13-0ubuntu3.5" {
		t.Fatalf("%+v", got)
	}
	if len(MatchDeb([]repoindex.InstalledPackage{{Name: "openssl", Version: "3.0.13-0ubuntu3.5"}}, fx)) != 0 {
		t.Fatal("fixed version flagged")
	}
}

// Real data, downloaded from the vendors (testdata/).
func TestRealOSVXZBackdoor(t *testing.T) {
	f, err := os.Open("testdata/OSV-UBUNTU-CVE-2024-3094.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fx, err := ParseOSV(f, "Ubuntu:20.04:LTS")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, x := range fx {
		if x.CVE == "CVE-2024-3094" && x.Package == "liblzma5" && x.Fixed == "5.2.4-1ubuntu1.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("liblzma5 fix not found in %+v", fx)
	}
}

func TestRealUSNUsesRelatedCVEs(t *testing.T) {
	f, err := os.Open("testdata/OSV-USN-6000-1.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fx, err := ParseOSV(f, "Ubuntu:20.04:LTS")
	if err != nil || len(fx) == 0 {
		t.Fatalf("%v %d", err, len(fx))
	}
	for _, x := range fx {
		if !strings.HasPrefix(x.CVE, "CVE-") || x.Advisory != "USN-6000-1" {
			t.Fatalf("bad fix %+v", x)
		}
	}
}

func TestRealV5(t *testing.T) {
	for file, want := range map[string]float64{"testdata/CVE-2021-44228.json": 10, "testdata/CVE-2024-3094.json": 10} {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ParseV5(f)
		f.Close()
		if err != nil || c.CVSS != want || c.Description == "" {
			t.Fatalf("%s: %+v %v", file, c, err)
		}
	}
}

func TestParseRealExploitDBSample(t *testing.T) {
	f, err := os.Open("testdata/files_exploits.sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := ParseExploitDB(f)
	if err != nil {
		t.Fatal(err)
	}
	e := m["CVE-1999-1015"]
	if len(e) != 1 || e[0].EDBID != "19046" || e[0].Platform != "aix" || !e[0].Verified || !strings.Contains(e[0].Description, "AppleShare") {
		t.Fatalf("%+v", e)
	}
	if len(m) < 100 {
		t.Fatalf("only %d CVEs indexed", len(m))
	}
}

func TestParseExploitDBMultipleCVEs(t *testing.T) {
	m, err := ParseExploitDB(strings.NewReader("id,description,codes\n1,\"a, b\",CVE-2020-1;OSVDB-2;CVE-2020-2\n2,c,\n"))
	if err != nil || len(m) != 2 || len(m["CVE-2020-2"]) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := ParseExploitDB(strings.NewReader("x,y\n1,2\n")); err == nil {
		t.Fatal("bad header accepted")
	}
}

func TestParseMSRC(t *testing.T) {
	f, err := os.Open("testdata/msrc-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := ParseMSRC(f)
	if err != nil {
		t.Fatal(err)
	}
	// CVE-2024-43451 -> KB5048654 (once, despite two remediations) and KB5048661;
	// "Click to Run" and the release-note entry are ignored; CVE-2024-43452 -> KB5049613.
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if got[0].KB != "KB5048654" || got[0].CVSS != 6.5 || !got[0].Exploited || got[1].KB != "KB5048661" || got[2].KB != "KB5049613" || got[2].Exploited {
		t.Fatalf("%+v", got)
	}
}

func TestRealAlmaAndRockyAdvisories(t *testing.T) {
	f, _ := os.Open("testdata/OSV-ALSA-2024-0025.json")
	defer f.Close()
	fx, err := ParseOSV(f, "AlmaLinux:9")
	if err != nil || len(fx) == 0 {
		t.Fatalf("%v %d", err, len(fx))
	}
	var ff *Fix
	for i := range fx {
		if fx[i].Package == "firefox" && fx[i].CVE == "CVE-2023-6856" {
			ff = &fx[i]
		}
	}
	if ff == nil || ff.Fixed != "115.6.0-1.el9_3.alma" || ff.Advisory != "ALSA-2024:0025" || ff.Ecosystem != "AlmaLinux:9" {
		t.Fatalf("%+v", ff)
	}
	old := []repoindex.InstalledPackage{{Name: "firefox", Version: "0:115.5.0-1.el9_3.alma", Arch: "x86_64"}}
	if got := MatchRPM(old, fx); len(got) == 0 || got[0].FixedIn != "115.6.0-1.el9_3.alma" {
		t.Fatalf("old firefox not flagged: %+v", got)
	}
	if got := MatchRPM([]repoindex.InstalledPackage{{Name: "firefox", Version: "115.6.0-1.el9_3.alma", Arch: "x86_64"}}, fx); len(got) != 0 {
		t.Fatalf("fixed firefox flagged: %+v", got)
	}

	r, _ := os.Open("testdata/OSV-RLSA-2019-1152.json")
	defer r.Close()
	rx, err := ParseOSV(r, "Rocky Linux:8")
	if err != nil || len(rx) != 1 || rx[0].Package != "python-jinja2" || rx[0].Fixed != "0:2.10.1-2.el8_0" || rx[0].CVE != "CVE-2019-10906" {
		t.Fatalf("%v %+v", err, rx)
	}
	// An epoch on one side only still compares by version.
	if got := MatchRPM([]repoindex.InstalledPackage{{Name: "python-jinja2", Version: "2.10-1.el8", Arch: "noarch"}}, rx); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestEcosystemFor(t *testing.T) {
	for _, c := range []struct{ id, ver, eco, fmt string }{
		{"ubuntu", "24.04", "Ubuntu:24.04:LTS", "deb"}, {"almalinux", "9.4", "AlmaLinux:9", "rpm"},
		{"rocky", "8.10", "Rocky Linux:8", "rpm"}, {"debian", "12", "", ""},
	} {
		eco, f := EcosystemFor(model.Server{OSID: c.id, OSVersion: c.ver})
		if eco != c.eco || f != c.fmt {
			t.Errorf("%s: %q %q", c.id, eco, f)
		}
	}
}
