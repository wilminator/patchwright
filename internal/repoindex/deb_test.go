package repoindex

import (
	"os"
	"strings"
	"testing"
)

func TestCompareDeb(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1:0.5", "2.0", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0-1ubuntu1", "1.0-1ubuntu2", -1},
		{"2.36-9ubuntu1.1", "2.36-9ubuntu1", 1},
		{"1.0+dfsg-1", "1.0-1", 1},
		{"1.0a", "1.0", 1},
		{"1.0", "1.0-0", 0},
		{"007", "7", 0},
	}
	for _, c := range cases {
		if got := CompareDeb(c.a, c.b); got != c.want {
			t.Errorf("CompareDeb(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
		if got := CompareDeb(c.b, c.a); got != -c.want {
			t.Errorf("CompareDeb(%q,%q)=%d want %d", c.b, c.a, got, -c.want)
		}
	}
}

const sample = `Package: openssl
Architecture: amd64
Version: 3.0.13-0ubuntu3.5
Size: 1000
Filename: pool/main/o/openssl/openssl_3.0.13-0ubuntu3.5_amd64.deb
SHA256: abc
Description: toolkit
 long text: with colon

Package: curl
Architecture: amd64
Version: 8.5.0-2ubuntu10.1
Filename: pool/main/c/curl/curl_8.5.0-2ubuntu10.1_amd64.deb
`

func TestParseAndFind(t *testing.T) {
	pk, err := ParseDebPackages(strings.NewReader(sample))
	if err != nil || len(pk) != 2 {
		t.Fatalf("parse: %v %d", err, len(pk))
	}
	if pk[0].Size != 1000 || pk[0].SHA256 != "abc" {
		t.Errorf("fields: %+v", pk[0])
	}
	ups := FindDebUpdates([]InstalledPackage{
		{"openssl", "3.0.13-0ubuntu3.4", "amd64"},
		{"curl", "8.5.0-2ubuntu10.1", "amd64"},
	}, map[string][]DebPackage{"noble-security/main": pk})
	if len(ups) != 1 || ups[0].Name != "openssl" || ups[0].Repository != "noble-security/main" {
		t.Fatalf("updates: %+v", ups)
	}
}

func TestRealNobleSecurityIndex(t *testing.T) {
	f, err := os.Open("testdata/Packages.noble-security.main.amd64")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pk, err := ParseDebPackages(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != 150 {
		t.Fatalf("parsed %d stanzas, want 150", len(pk))
	}
	for _, p := range pk {
		if p.Name == "" || p.Version == "" || p.Filename == "" || p.SHA256 == "" || p.Size == 0 {
			t.Fatalf("incomplete: %+v", p)
		}
	}
	// accountsservice 23.13.9-2ubuntu6.1 is newer than the release version.
	ups := FindDebUpdates([]InstalledPackage{{"accountsservice", "23.13.9-2ubuntu6", "amd64"}}, map[string][]DebPackage{"noble-security/main": pk})
	if len(ups) != 1 || ups[0].Available.Version != "23.13.9-2ubuntu6.1" {
		t.Fatalf("%+v", ups)
	}
}
