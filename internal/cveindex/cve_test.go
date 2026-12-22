package cveindex

import (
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
	fx, err := ParseOSV(strings.NewReader(`{"id":"USN-1-1","aliases":["CVE-2024-9"],
"affected":[{"package":{"name":"openssl"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0.13-0ubuntu3.5"}]}]}]}`))
	if err != nil || len(fx) != 1 {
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
