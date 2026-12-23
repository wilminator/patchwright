package cveindex

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/repoindex"
)

// Default data locations (OSV's public bulk export, and the CVE Program's
// per-CVE JSON files on GitHub).
const (
	DefaultOSVUbuntuURL = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip"
	DefaultCVEBaseURL   = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
)

// Service imports advisories and tells which CVEs affect a server.
type Service struct {
	Store      *Store
	HTTP       *http.Client
	OSVUbuntu  string // bulk zip URL; empty means the default
	OSVAlma    string
	OSVRocky   string
	CVEBaseURL string // empty means the default
	// ExploitDBURL overrides the Exploit-DB index address.
	ExploitDBURL string
	// MSRCURL overrides the Microsoft security update guide address.
	MSRCURL string
	Log     *slog.Logger
}

func (s *Service) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return http.DefaultClient
}

// Vendor export locations (OSV bulk exports, one zip per distribution).
const (
	DefaultOSVAlmaURL  = "https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip"
	DefaultOSVRockyURL = "https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip"
)

// EcosystemFor names the OSV ecosystem of a server's OS release, and the
// package format ("deb" or "rpm"). It returns "" for an unsupported OS.
func EcosystemFor(srv model.Server) (ecosystem, format string) {
	major, _, _ := strings.Cut(srv.OSVersion, ".")
	switch srv.OSID {
	case "ubuntu":
		return UbuntuEcosystem(srv.OSVersion), "deb"
	case "almalinux":
		return "AlmaLinux:" + major, "rpm"
	case "rocky":
		return "Rocky Linux:" + major, "rpm"
	}
	return "", ""
}

func (s *Service) osvURL(ecosystem string) string {
	switch {
	case strings.HasPrefix(ecosystem, "Ubuntu:"):
		if s.OSVUbuntu != "" {
			return s.OSVUbuntu
		}
		return DefaultOSVUbuntuURL
	case strings.HasPrefix(ecosystem, "AlmaLinux:"):
		if s.OSVAlma != "" {
			return s.OSVAlma
		}
		return DefaultOSVAlmaURL
	case strings.HasPrefix(ecosystem, "Rocky Linux:"):
		if s.OSVRocky != "" {
			return s.OSVRocky
		}
		return DefaultOSVRockyURL
	}
	return ""
}

// SyncAdvisories imports advisories for the given OSV ecosystems (for
// example "Ubuntu:24.04:LTS", "AlmaLinux:9"). Ecosystems of one distribution
// share a download.
func (s *Service) SyncAdvisories(ctx context.Context, ecosystems []string) error {
	by := map[string][]string{}
	for _, e := range ecosystems {
		u := s.osvURL(e)
		if u == "" {
			return fmt.Errorf("unsupported ecosystem %q", e)
		}
		by[u] = append(by[u], e)
	}
	var first error
	for u, list := range by {
		if err := s.syncZip(ctx, u, list); err != nil {
			for _, e := range list {
				_ = s.Store.SetSyncError(ctx, e, err.Error())
			}
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// UbuntuEcosystem names an Ubuntu release the way OSV does: LTS releases
// (xx.04 of an even year) carry ":LTS".
func UbuntuEcosystem(versionID string) string {
	y, m, ok := strings.Cut(versionID, ".")
	yy, err := strconv.Atoi(y)
	if ok && err == nil && m == "04" && yy%2 == 0 {
		return "Ubuntu:" + versionID + ":LTS"
	}
	return "Ubuntu:" + versionID
}

// SyncUbuntu imports Ubuntu advisories (see SyncAdvisories).
func (s *Service) SyncUbuntu(ctx context.Context, ecosystems []string) error {
	return s.SyncAdvisories(ctx, ecosystems)
}

func (s *Service) syncZip(ctx context.Context, url string, ecosystems []string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp("", "pw-osv-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	// Cap the download so a bad mirror cannot fill the disk.
	if _, err := io.Copy(tmp, io.LimitReader(resp.Body, 2<<30)); err != nil {
		return err
	}
	st, err := tmp.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(tmp, st.Size())
	if err != nil {
		return fmt.Errorf("OSV export is not a zip: %w", err)
	}
	// The export holds millions of fixes (most for kernel variants nobody
	// runs). Keep only packages that are installed on some server.
	names, err := s.Store.InstalledNames(ctx, formatOf(ecosystems))
	if err != nil {
		return err
	}
	by := parseZipFixes(zr, ecosystems, names)
	for _, e := range ecosystems {
		if err := s.Store.ReplaceFixes(ctx, e, by[e]); err != nil {
			return err
		}
	}
	return nil
}

// recordURL is where the CVE Program keeps one record: cves/YYYY/NNxxx/ID.json
// (the folder is the number with its last three digits replaced by xxx).
func recordURL(base, id string) (string, bool) {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "CVE" || len(parts[2]) < 4 {
		return "", false
	}
	n := parts[2]
	return fmt.Sprintf("%s/%s/%sxxx/%s.json", base, parts[1], n[:len(n)-3], id), true
}

// Enrich makes sure the details of each CVE are stored, fetching missing
// ones one at a time. A CVE that cannot be fetched is skipped.
func (s *Service) Enrich(ctx context.Context, ids []string) {
	base := s.CVEBaseURL
	if base == "" {
		base = DefaultCVEBaseURL
	}
	have, err := s.Store.Records(ctx, ids)
	if err != nil {
		return
	}
	for _, id := range ids {
		if _, ok := have[id]; ok {
			continue
		}
		url, ok := recordURL(base, id)
		if !ok {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		c, err := s.fetchRecord(cctx, url)
		cancel()
		if err != nil {
			if s.Log != nil {
				s.Log.Debug("cve record fetch failed", "cve", id, "err", err)
			}
			continue
		}
		_ = s.Store.SaveRecord(ctx, c)
	}
}

func (s *Service) fetchRecord(ctx context.Context, url string) (CVE, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return CVE{}, err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return CVE{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return CVE{}, fmt.Errorf("%s", resp.Status)
	}
	return ParseV5(io.LimitReader(resp.Body, 8<<20))
}

// ServerCVE is one CVE affecting an installed package.
type ServerCVE struct {
	CVE         string  `json:"cve"`
	Advisory    string  `json:"advisory"`
	Package     string  `json:"package"`
	Installed   string  `json:"installed"`
	FixedIn     string  `json:"fixed_in"`
	CVSS        float64 `json:"cvss"`
	Description string  `json:"description"`
	// Exploits lists public exploits (Exploit-DB) known for the CVE.
	Exploits []Exploit `json:"exploits"`
}

// ForServer lists the CVEs that the advisories say are fixed in a newer
// version than the one installed, for an Ubuntu server. It adds stored CVE
// details when present; call Enrich to fetch missing ones.
func (s *Service) ForServer(ctx context.Context, srv model.Server, pkgs []model.Package) ([]ServerCVE, error) {
	eco, format := EcosystemFor(srv)
	if eco == "" {
		return []ServerCVE{}, nil
	}
	want := "dpkg"
	if format == "rpm" {
		want = "rpm"
	}
	var inst []repoindex.InstalledPackage
	var names []string
	for _, p := range pkgs {
		if p.Source == want {
			inst = append(inst, repoindex.InstalledPackage{Name: p.Name, Version: p.Version, Arch: p.Arch})
			names = append(names, p.Name)
		}
	}
	fixes, err := s.Store.FixesFor(ctx, eco, names)
	if err != nil {
		return nil, err
	}
	var found []Finding
	if format == "rpm" {
		found = MatchRPM(inst, fixes)
	} else {
		found = MatchDeb(inst, fixes)
	}
	ids := make([]string, 0, len(found))
	for _, f := range found {
		ids = append(ids, f.CVE)
	}
	recs, err := s.Store.Records(ctx, ids)
	if err != nil {
		return nil, err
	}
	exps, err := s.Store.ExploitsFor(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]ServerCVE, 0, len(found))
	for _, f := range found {
		r := recs[f.CVE]
		out = append(out, ServerCVE{CVE: f.CVE, Advisory: f.Advisory, Package: f.Package, Installed: f.Installed,
			FixedIn: f.FixedIn, CVSS: r.CVSS, Description: r.Description, Exploits: exps[f.CVE]})
	}
	return out, nil
}

// SyncExploitDB downloads Exploit-DB's public index and replaces the stored
// one. It returns how many CVE-to-exploit links were stored.
func (s *Service) SyncExploitDB(ctx context.Context) (int, error) {
	url := s.ExploitDBURL
	if url == "" {
		url = DefaultExploitDBURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	m, err := ParseExploitDB(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return 0, err
	}
	if len(m) == 0 {
		return 0, fmt.Errorf("the exploit index listed no CVEs")
	}
	return s.Store.ReplaceExploits(ctx, m)
}

// SyncMSRC downloads Microsoft's security update guide for each month
// (named like "2024-Nov") and stores which KB fixes which CVE. It returns how
// many months were stored; months Microsoft has no document for are skipped.
func (s *Service) SyncMSRC(ctx context.Context, months []string) (int, error) {
	base := s.MSRCURL
	if base == "" {
		base = DefaultMSRCURL
	}
	stored := 0
	var firstErr error
	for _, m := range months {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+m, nil)
		if err != nil {
			return stored, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := s.client().Do(req)
		if err != nil {
			return stored, err
		}
		if resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			if firstErr == nil {
				firstErr = fmt.Errorf("MSRC %s: %s", m, resp.Status)
			}
			continue
		}
		links, err := ParseMSRC(io.LimitReader(resp.Body, 512<<20))
		resp.Body.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("MSRC %s: %w", m, err)
			}
			continue
		}
		if err := s.Store.SaveMSRCMonth(ctx, m, links); err != nil {
			return stored, err
		}
		stored++
	}
	return stored, firstErr
}

// RecentMonths lists the last n months (ending with now's) in MSRC's naming.
func RecentMonths(now time.Time, n int) []string {
	var out []string
	t := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		out = append(out, t.Format("2006-Jan"))
		t = t.AddDate(0, -1, 0)
	}
	return out
}

// formatOf says whether ecosystems hold deb or rpm packages.
func formatOf(ecosystems []string) string {
	for _, e := range ecosystems {
		if strings.HasPrefix(e, "AlmaLinux:") || strings.HasPrefix(e, "Rocky Linux:") {
			return "rpm"
		}
	}
	return "deb"
}

// parseZipFixes reads every advisory in an OSV export and returns the fixes
// of the wanted ecosystems, keyed by ecosystem. names, when not nil, limits
// the result to those package names. Malformed entries are skipped.
func parseZipFixes(zr *zip.Reader, ecosystems []string, names map[string]bool) map[string][]Fix {
	want := map[string]bool{}
	for _, e := range ecosystems {
		want[e] = true
	}
	by := map[string][]Fix{}
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		fixes, err := ParseOSV(rc, "")
		rc.Close()
		if err != nil {
			continue
		}
		for _, f := range fixes {
			if want[f.Ecosystem] && (names == nil || names[f.Package]) {
				by[f.Ecosystem] = append(by[f.Ecosystem], f)
			}
		}
	}
	return by
}
