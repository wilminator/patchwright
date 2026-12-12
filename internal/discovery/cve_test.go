package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A trimmed NVD API 2.0 response: a range with a bound, an Oracle-style
// exact version with an update number, a low score, and a non-vulnerable
// "running on" statement that must be ignored.
const nvdSample = `{"resultsPerPage":3,"startIndex":0,"totalResults":3,"format":"NVD_CVE","vulnerabilities":[
 {"cve":{"id":"CVE-2021-44228","published":"2021-12-10T10:15:09.143",
  "descriptions":[{"lang":"es","value":"x"},{"lang":"en","value":"Log4Shell"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":10.0,"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*","versionStartIncluding":"2.0-beta9","versionEndExcluding":"2.15.0"},
    {"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2025-1111","published":"2025-03-01T00:00:00.000",
  "descriptions":[{"lang":"en","value":"Java thing"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jre:1.8.0:update_291:*:*:*:*:*:*"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jre:17.0.9:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2025-2222","published":"2025-04-01T00:00:00.000",
  "descriptions":[{"lang":"en","value":"minor"}],
  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":4.3,"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"}]}]}]}}]}`

const kevSample = `{"title":"CISA","catalogVersion":"2026.12.01","vulnerabilities":[
 {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","dateAdded":"2021-12-10","shortDescription":"Log4Shell","knownRansomwareCampaignUse":"Known"},
 {"cveID":"CVE-2026-9999","vendorProject":"Acme Corp","product":"Widget Server","dateAdded":"2026-06-01","shortDescription":"Widget RCE","knownRansomwareCampaignUse":"Unknown"}]}`

func TestParseFeedAndMatching(t *testing.T) {
	var got []CVE
	kind, err := ParseFeed(strings.NewReader(nvdSample), func(c CVE) error { got = append(got, c); return nil })
	if err != nil || kind != "nvd" || len(got) != 3 {
		t.Fatalf("%v %s %d", err, kind, len(got))
	}
	l4 := got[0]
	if l4.CVSS != 10 || l4.Description != "Log4Shell" || len(l4.Matches) != 1 || l4.Published == nil {
		t.Errorf("log4j: %+v", l4)
	}
	cases := []struct {
		cve     CVE
		cpes    []string
		version string
		want    bool
	}{
		{l4, []string{"apache:log4j"}, "2.14.1", true},
		{l4, []string{"apache:log4j"}, "2.15.0", false}, // end excluding
		{l4, []string{"apache:log4j"}, "2.0", true},     // start 2.0-beta9 sorts below 2.0
		{l4, []string{"apache:log4j"}, "1.2.17", false},
		{l4, []string{"apache:log4j"}, "", false}, // unknown version is not "vulnerable"
		{l4, []string{"apache:tomcat"}, "2.14.1", false},
		{got[1], []string{"oracle:jre"}, "1.8.0_291", true}, // Oracle update number
		{got[1], []string{"oracle:jre"}, "1.8.0_292", false},
		{got[1], []string{"oracle:jdk", "oracle:jre"}, "17.0.9", true},
		{got[2], []string{"apache:log4j"}, "9.9.9", true}, // no bounds: every version
	}
	for i, c := range cases {
		if g := c.cve.AffectsVersion(c.cpes, c.version); g != c.want {
			t.Errorf("case %d (%s %s): got %v want %v", i, c.cve.ID, c.version, g, c.want)
		}
	}
	var kev []CVE
	kind, err = ParseFeed(strings.NewReader(kevSample), func(c CVE) error { kev = append(kev, c); return nil })
	if err != nil || kind != "kev" || len(kev) != 2 || kev[1].KEVProduct != "acme_corp:widget_server" || !kev[0].Ransomware {
		t.Fatalf("kev: %v %s %+v", err, kind, kev)
	}
	if _, err := ParseFeed(strings.NewReader(`{"a":1}`), func(CVE) error { return nil }); err == nil {
		t.Error("a file with no vulnerabilities must be refused")
	}
	if _, err := ParseFeed(strings.NewReader(`[1]`), func(CVE) error { return nil }); err == nil {
		t.Error("an array must be refused")
	}
}

func TestDefinitionCPEValidation(t *testing.T) {
	d := Definition{Key: "a", Name: "A", OSFamily: "any", Patterns: []string{"a"}, CPEs: []string{"apache:log4j"}}
	if err := ValidateDefinition(d); err != nil {
		t.Fatal(err)
	}
	d.CPEs = []string{"Apache"}
	if ValidateDefinition(d) == nil {
		t.Error("cpe without product accepted")
	}
}

func TestCoveredBy(t *testing.T) {
	defs, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	for _, covered := range []string{"apache:log4j", "apache:log4j2", "vmware:spring_framework", "7-zip:7-zip", "jenkins:jenkins"} {
		if !coveredBy(covered, defs) {
			t.Errorf("%s should count as covered", covered)
		}
	}
	for _, gap := range []string{"acme_corp:widget_server", "sap:netweaver"} {
		if coveredBy(gap, defs) {
			t.Errorf("%s should be a gap", gap)
		}
	}
}

func TestFeedAndRisk(t *testing.T) {
	f := newDB(t)
	ctx := context.Background()
	if err := f.st.SeedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	defs, _ := f.st.ListDefinitions(ctx, DefFilter{})
	var l4 Definition
	for _, d := range defs {
		if d.Key == "log4j-core" {
			l4 = d
		}
	}
	if len(l4.CPEs) == 0 {
		t.Fatal("log4j-core has no cpes")
	}
	// Findings: one vulnerable and one fixed version.
	meta := ScanMeta{ServerID: f.srv.ID, DefinitionIDs: []int64{l4.ID}, Complete: true}
	if err := f.st.SaveScan(ctx, meta, []Finding{
		{ServerID: f.srv.ID, DefinitionID: l4.ID, Path: "/a/log4j-core-2.14.1.jar", Version: "2.14.1", ManagedBy: "none"},
		{ServerID: f.srv.ID, DefinitionID: l4.ID, Path: "/b/log4j-core-2.17.1.jar", Version: "2.17.1", ManagedBy: "none"},
	}); err != nil {
		t.Fatal(err)
	}
	// Offline import of both feeds; the NVD file includes a low-score CVE that is filtered.
	res, err := f.st.ImportFeed(ctx, strings.NewReader(nvdSample), DefaultMinCVSS)
	if err != nil || res.Kind != "nvd" || res.Stored != 2 || res.Skipped != 1 {
		t.Fatalf("nvd import: %+v %v", res, err)
	}
	if res, err = f.st.ImportFeed(ctx, strings.NewReader(kevSample), DefaultMinCVSS); err != nil || res.Kind != "kev" || res.Stored != 2 {
		t.Fatalf("kev import: %+v %v", res, err)
	}
	if err := f.st.RecomputeRisk(ctx, nil); err != nil {
		t.Fatal(err)
	}
	cves, err := f.st.CVEsFor(ctx, l4.ID, "2.14.1")
	if err != nil || len(cves) != 1 || cves[0].ID != "CVE-2021-44228" || !cves[0].KEV || cves[0].CVSS != 10 {
		t.Fatalf("CVEsFor 2.14.1: %+v %v", cves, err)
	}
	if cves, _ = f.st.CVEsFor(ctx, l4.ID, "2.17.1"); len(cves) != 0 {
		t.Errorf("fixed version flagged: %+v", cves)
	}
	var count, kev int
	var max float64
	if err := f.st.DB.QueryRow(ctx, `SELECT cve_count, max_cvss, kev_count FROM discovery_version_risk
		WHERE definition_id=$1 AND version='2.14.1'`, l4.ID).Scan(&count, &max, &kev); err != nil || count != 1 || max != 10 || kev != 1 {
		t.Errorf("risk row: %d %v %d %v", count, max, kev, err)
	}
	// Re-importing KEV must not wipe NVD's score; importing NVD again keeps the KEV flag.
	if _, err := f.st.ImportFeed(ctx, strings.NewReader(kevSample), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ImportFeed(ctx, strings.NewReader(nvdSample), DefaultMinCVSS); err != nil {
		t.Fatal(err)
	}
	var score float32
	var isKEV bool
	_ = f.st.DB.QueryRow(ctx, `SELECT cvss, kev FROM cve_entries WHERE id='CVE-2021-44228'`).Scan(&score, &isKEV)
	if score != 10 || !isKEV {
		t.Errorf("merge lost data: %v %v", score, isKEV)
	}
	// Suggestions: the KEV-only Acme product is a gap, log4j is covered. Use
	// a pinned years window wide enough for the 2026 sample.
	sug, err := f.st.Suggestions(ctx, 5, 7, 20)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range sug {
		if s.Product == "acme_corp:widget_server" && s.KEV == 1 {
			found = true
		}
		if strings.HasPrefix(s.Product, "apache:log4j") {
			t.Errorf("covered product suggested: %+v", s)
		}
	}
	if !found {
		t.Errorf("acme gap missing: %+v", sug)
	}
	// API: import through HTTP, status, suggestions.
	rec := f.call(adminP, "POST", "/api/v1/discovery/cve/import?min_cvss=9", nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("empty import body: %d", rec.Code)
	}
	if rec := f.call(viewerP, "POST", "/api/v1/discovery/cve/sync", nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer sync: %d", rec.Code)
	}
	if rec := f.call(viewerP, "GET", "/api/v1/discovery/cve/status", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cves":`) {
		t.Errorf("status: %d %s", rec.Code, rec.Body)
	}
	if rec := f.call(viewerP, "GET", fmt.Sprintf("/api/v1/discovery/cve?definition_id=%d&version=2.14.1", l4.ID), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2021-44228") {
		t.Errorf("cve list: %d %s", rec.Code, rec.Body)
	}
}

// The downloader against a fake NVD and KEV server: pages, API key header,
// the min score filter, and one product per query.
func TestFeedDownload(t *testing.T) {
	f := newDB(t)
	ctx := context.Background()
	var queries []string
	var keyHeader string
	mux := http.NewServeMux()
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("virtualMatchString"))
		keyHeader = r.Header.Get("apiKey")
		fmt.Fprint(w, nvdSample)
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, kevSample) })
	ts := httptest.NewServer(mux)
	defer ts.Close()
	feed := &Feed{NVDURL: ts.URL + "/nvd", KEVURL: ts.URL + "/kev", APIKey: "k", Pause: time.Millisecond}
	if r, err := feed.SyncKEV(ctx, f.st); err != nil || r.Stored != 2 {
		t.Fatalf("kev: %+v %v", r, err)
	}
	r, err := feed.SyncNVD(ctx, f.st, []string{"apache:log4j", "oracle:jre"}, 7)
	if err != nil || r.Stored != 4 || len(queries) != 2 || queries[0] != "cpe:2.3:a:apache:log4j" || keyHeader != "k" {
		t.Fatalf("nvd: %+v %v %v key=%q", r, err, queries, keyHeader)
	}
	bad := &Feed{KEVURL: ts.URL + "/missing"}
	if _, err := bad.SyncKEV(ctx, f.st); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404 not reported: %v", err)
	}
}
