//go:build live

package cveindex

// Live check of the CVE List V5 parser against a real record (Log4Shell).

import (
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
