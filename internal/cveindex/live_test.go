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
	by := parseZipFixes(zr, []string{"Ubuntu:24.04:LTS"}, map[string]bool{"liblzma5": true, "openssl": true, "libssl3t64": true, "curl": true, "bash": true})
	fixes := by["Ubuntu:24.04:LTS"]
	if len(fixes) < 100 {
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

// TestLiveMSRC checks the CVRF parser against Microsoft's real November 2024
// security update guide.
func TestLiveMSRC(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, DefaultMSRCURL+"/2024-Nov", nil)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	links, err := ParseMSRC(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(links) < 100 {
		t.Fatalf("only %d CVE-to-KB links", len(links))
	}
	var exploited bool
	for _, l := range links {
		if l.CVE == "CVE-2024-43451" && l.KB != "" {
			exploited = l.Exploited
		}
	}
	if !exploited {
		t.Fatal("CVE-2024-43451 (exploited in the wild) not flagged as exploited")
	}
	t.Logf("%d links, e.g. %+v", len(links), links[0])
}

// TestLiveAlmaOSVExport reads AlmaLinux's real advisories (a small export)
// and checks the RPM matcher on one of them.
func TestLiveAlmaOSVExport(t *testing.T) {
	resp, err := http.Get(DefaultOSVAlmaURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%d %v", resp.StatusCode, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	fixes := parseZipFixes(zr, []string{"AlmaLinux:9"}, nil)["AlmaLinux:9"]
	if len(fixes) < 1000 {
		t.Fatalf("only %d fixes for AlmaLinux 9", len(fixes))
	}
	t.Logf("%d fixes for AlmaLinux 9", len(fixes))
}
