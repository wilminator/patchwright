//go:build live

package repoindex

// Live checks against the real Ubuntu archive. Run only by the live-data
// workflow: go test -tags live ./internal/repoindex/

import (
	"compress/gzip"
	"net/http"
	"testing"
)

func TestLiveUbuntuPackages(t *testing.T) {
	const url = "https://archive.ubuntu.com/ubuntu/dists/noble-security/main/binary-amd64/Packages.gz"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParseDebPackages(zr)
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) < 100 {
		t.Fatalf("only %d packages parsed", len(pk))
	}
	for _, p := range pk[:20] {
		if p.Filename == "" || p.SHA256 == "" || p.Size == 0 {
			t.Fatalf("incomplete entry: %+v", p)
		}
	}
	t.Logf("parsed %d packages", len(pk))
}
