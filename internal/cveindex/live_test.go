//go:build live

package cveindex

// Live check of the CVE List V5 parser against a real record (Log4Shell).

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"testing"
)

func TestLiveCVEListV5(t *testing.T) {
	const url = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	c, err := ParseV5(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "CVE-2021-44228" || c.Description == "" || c.CVSS < 9 {
		t.Fatalf("unexpected record: %+v", c)
	}
}

// TestLiveUbuntuOSVExport reads the real bulk export and checks it yields
// plenty of fixes, including the well-known xz backdoor.
func TestLiveUbuntuOSVExport(t *testing.T) {
	resp, err := http.Get(DefaultOSVUbuntuURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	by := parseZipFixes(zr, []string{"Ubuntu:24.04:LTS"})
	fixes := by["Ubuntu:24.04:LTS"]
	if len(fixes) < 1000 {
		t.Fatalf("only %d fixes for 24.04", len(fixes))
	}
	var xz bool
	for _, f := range fixes {
		if f.CVE == "CVE-2024-3094" && f.Package == "liblzma5" {
			xz = true
		}
	}
	if !xz {
		t.Fatal("xz backdoor fix not found")
	}
	t.Logf("%d zip entries, %d fixes for 24.04 LTS (%d MB)", len(zr.File), len(fixes), len(data)>>20)
}
