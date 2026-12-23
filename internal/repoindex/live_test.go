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

// TestLiveRPMRepositories fetches the real AlmaLinux 9 and Rocky Linux 9 BaseOS
// repositories the way a source does: the vendor's public key verifies
// repomd.xml.asc, then the primary index and one package are checked by
// SHA-256.
func TestLiveRPMRepositories(t *testing.T) {
	for _, c := range []struct{ name, repo, key string }{
		{"AlmaLinux 9", "https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os", "https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9"},
		{"Rocky Linux 9", "https://download.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os", "https://download.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			resp, err := http.Get(c.key)
			if err != nil {
				t.Fatal(err)
			}
			key, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("key: %d %v", resp.StatusCode, err)
			}
			f := &Fetcher{Keyring: key}
			pk, err := f.FetchRPMIndex(ctx, RPMSource{BaseURL: c.repo})
			if err != nil {
				t.Fatal(err)
			}
			if len(pk) < 500 {
				t.Fatalf("only %d packages", len(pk))
			}
			t.Logf("%d packages", len(pk))
			// An installed bash older than the repository's is an update.
			var bash RPMPackage
			for _, p := range pk {
				if p.Name == "bash" && p.Arch == "x86_64" {
					bash = p
				}
			}
			if bash.Name == "" {
				t.Fatal("no bash in BaseOS")
			}
			ups := FindRPMUpdates([]InstalledPackage{{Name: "bash", Version: "0:4.0-1.el9", Arch: "x86_64"}}, pk)
			if len(ups) != 1 || ups[0].Available.Version != bash.Version {
				t.Fatalf("%+v", ups)
			}
			// Download the smallest package and check it against the index.
			small := pk[0]
			for _, p := range pk {
				if p.Size > 0 && p.Size < small.Size {
					small = p
				}
			}
			tmp, err := os.CreateTemp("", "pw-rpm-*")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(tmp.Name())
			defer tmp.Close()
			dp := DebPackage{Name: small.Name, Filename: small.Filename, Size: small.Size, SHA256: small.SHA256}
			if err := f.FetchPackage(ctx, c.repo, dp, tmp); err != nil {
				t.Fatal(err)
			}
			t.Logf("fetched and verified %s (%d bytes)", small.Filename, small.Size)
		})
	}
}
