package cveindex

import (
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
