//go:build live

package repoindex

// Live checks against the real Ubuntu archive. Run only by the live-data
// workflow: go test -tags live ./internal/repoindex/

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"os"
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

// TestLiveFetchVerified runs the whole chain: InRelease signature, index
// checksum, parse, and one verified package download.
func TestLiveFetchVerified(t *testing.T) {
	key, err := os.ReadFile("keyrings/ubuntu-archive-keyring.gpg")
	if err != nil {
		t.Fatal(err)
	}
	f := &Fetcher{Keyring: key}
	const base = "https://archive.ubuntu.com/ubuntu"
	idx, err := f.FetchIndexes(context.Background(), DebSource{BaseURL: base, Suite: "noble-security", Components: []string{"main"}, Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	pk := idx["noble-security/main"]
	if len(pk) < 100 {
		t.Fatalf("only %d packages", len(pk))
	}
	// Download the smallest package to keep the run light.
	small := pk[0]
	for _, p := range pk {
		if p.Size < small.Size {
			small = p
		}
	}
	if err := f.FetchPackage(context.Background(), base, small, io.Discard); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified %d packages; downloaded %s (%d bytes)", len(pk), small.Name, small.Size)
}
