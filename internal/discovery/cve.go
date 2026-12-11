package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/catalog"
)

// CPEMatch is one "this product, these versions" statement from a CVE.
// Exactly one of Version (a single version) or the range fields is used.
type CPEMatch struct {
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version,omitempty"`
	StartIncl string `json:"start_incl,omitempty"`
	StartExcl string `json:"start_excl,omitempty"`
	EndIncl   string `json:"end_incl,omitempty"`
	EndExcl   string `json:"end_excl,omitempty"`
}

// Key is the lowercase "vendor:product" used in definitions' cpes.
func (m CPEMatch) Key() string { return m.Vendor + ":" + m.Product }

// CVE is what the feed stores about one vulnerability.
type CVE struct {
	ID          string     `json:"id"`
	Published   *time.Time `json:"published"`
	CVSS        float64    `json:"cvss"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	KEV         bool       `json:"kev"`
	KEVAdded    *time.Time `json:"kev_added"`
	Ransomware  bool       `json:"ransomware"`
	Matches     []CPEMatch `json:"matches"`
	// KEVProduct is "vendor:product" as CISA names it (no CPE data); used
	// for hunt suggestions when NVD data is absent.
	KEVProduct string `json:"kev_product,omitempty"`
}

// Products lists the distinct vendor:product keys of the CVE.
func (c CVE) Products() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range c.Matches {
		if !seen[m.Key()] {
			seen[m.Key()] = true
			out = append(out, m.Key())
		}
	}
	if c.KEVProduct != "" && !seen[c.KEVProduct] {
		out = append(out, c.KEVProduct)
	}
	return out
}

// normVersion makes Oracle-style "1.8.0_292" comparable ("1.8.0.292").
func normVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	return strings.ReplaceAll(v, "_", ".")
}

// Affects reports whether version falls inside this statement. An empty
// version never matches: a finding without a version is "unknown", not
// "vulnerable".
func (m CPEMatch) Affects(version string) bool {
	v := normVersion(version)
	if v == "" {
		return false
	}
	if m.Version != "" {
		return catalog.CompareVersions(v, normVersion(m.Version)) == 0
	}
	if m.StartIncl == "" && m.StartExcl == "" && m.EndIncl == "" && m.EndExcl == "" {
		return true // "*" with no bounds: every version
	}
	if m.StartIncl != "" && catalog.CompareVersions(v, normVersion(m.StartIncl)) < 0 {
		return false
	}
	if m.StartExcl != "" && catalog.CompareVersions(v, normVersion(m.StartExcl)) <= 0 {
		return false
	}
	if m.EndIncl != "" && catalog.CompareVersions(v, normVersion(m.EndIncl)) > 0 {
		return false
	}
	if m.EndExcl != "" && catalog.CompareVersions(v, normVersion(m.EndExcl)) >= 0 {
		return false
	}
	return true
}

// AffectsVersion reports whether the CVE names one of cpes (vendor:product)
// with a version range that contains version.
func (c CVE) AffectsVersion(cpes []string, version string) bool {
	for _, m := range c.Matches {
		for _, k := range cpes {
			if m.Key() == k && m.Affects(version) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------
// Parsing. Both feeds are a JSON object with a "vulnerabilities" array: NVD
// API 2.0 responses (also what the NVD "cves/2.0" download returns) and the
// CISA Known Exploited Vulnerabilities catalog. They are streamed element by
// element, so a file with hundreds of thousands of CVEs needs little memory.

type nvdItem struct {
	CVE *struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics map[string][]struct {
			CVSSData struct {
				BaseScore    float64 `json:"baseScore"`
				BaseSeverity string  `json:"baseSeverity"`
			} `json:"cvssData"`
			BaseSeverity string `json:"baseSeverity"` // v2 keeps it here
		} `json:"metrics"`
		Configurations []struct {
			Nodes []struct {
				CPEMatch []struct {
					Vulnerable            bool   `json:"vulnerable"`
					Criteria              string `json:"criteria"`
					VersionStartIncluding string `json:"versionStartIncluding"`
					VersionStartExcluding string `json:"versionStartExcluding"`
					VersionEndIncluding   string `json:"versionEndIncluding"`
					VersionEndExcluding   string `json:"versionEndExcluding"`
				} `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
	} `json:"cve"`
	// CISA KEV
	CveID              string `json:"cveID"`
	VendorProject      string `json:"vendorProject"`
	Product            string `json:"product"`
	DateAdded          string `json:"dateAdded"`
	ShortDescription   string `json:"shortDescription"`
	KnownRansomwareUse string `json:"knownRansomwareCampaignUse"`
}

// ParseFeed streams a feed file and calls fn for every CVE. It accepts NVD
// API 2.0 JSON and the CISA KEV catalog and reports which it saw.
func ParseFeed(r io.Reader, fn func(CVE) error) (kind string, err error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", errors.New("not a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return kind, err
		}
		key, _ := keyTok.(string)
		if key != "vulnerabilities" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return kind, err
			}
			continue
		}
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return kind, errors.New(`"vulnerabilities" is not an array`)
		}
		for dec.More() {
			var it nvdItem
			if err := dec.Decode(&it); err != nil {
				return kind, err
			}
			var c CVE
			switch {
			case it.CVE != nil:
				kind = "nvd"
				c = fromNVD(it)
			case it.CveID != "":
				kind = "kev"
				c = fromKEV(it)
			default:
				continue
			}
			if c.ID == "" {
				continue
			}
			if err := fn(c); err != nil {
				return kind, err
			}
		}
		if _, err := dec.Token(); err != nil { // closing ]
			return kind, err
		}
	}
	if kind == "" {
		return "", errors.New(`no "vulnerabilities" found: expected an NVD API 2.0 file or the CISA KEV catalog`)
	}
	return kind, nil
}

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func fromNVD(it nvdItem) CVE {
	n := it.CVE
	c := CVE{ID: n.ID}
	if t, err := time.Parse("2006-01-02T15:04:05.000", n.Published); err == nil {
		t = t.UTC()
		c.Published = &t
	} else if t, err := time.Parse(time.RFC3339, n.Published); err == nil {
		c.Published = &t
	}
	for _, d := range n.Descriptions {
		if d.Lang == "en" {
			c.Description = d.Value
			break
		}
	}
	if len(c.Description) > 600 {
		c.Description = c.Description[:600]
	}
	// Prefer the newest CVSS version that is present.
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if ms := n.Metrics[k]; len(ms) > 0 {
			c.CVSS = ms[0].CVSSData.BaseScore
			c.Severity = strings.ToLower(firstNonEmpty(ms[0].CVSSData.BaseSeverity, ms[0].BaseSeverity))
			break
		}
	}
	seen := map[CPEMatch]bool{}
	for _, cfg := range n.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				cm, ok := parseCPE(m.Criteria)
				if !ok {
					continue
				}
				cm.StartIncl, cm.StartExcl = m.VersionStartIncluding, m.VersionStartExcluding
				cm.EndIncl, cm.EndExcl = m.VersionEndIncluding, m.VersionEndExcluding
				if !seen[cm] {
					seen[cm] = true
					c.Matches = append(c.Matches, cm)
				}
			}
		}
	}
	return c
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// parseCPE reads "cpe:2.3:a:vendor:product:version:update:..." (applications
// only). A concrete version, with an "update_NNN" suffix for Oracle Java,
// becomes an exact match; "*" and "-" mean a range or every version.
func parseCPE(s string) (CPEMatch, bool) {
	f := splitCPE(s)
	if len(f) < 6 || f[0] != "cpe" || f[2] != "a" {
		return CPEMatch{}, false
	}
	m := CPEMatch{Vendor: cpeUnescape(f[3]), Product: cpeUnescape(f[4])}
	ver := cpeUnescape(f[5])
	if ver != "*" && ver != "-" && ver != "" {
		m.Version = ver
		if len(f) > 6 {
			if u := regexp.MustCompile(`^update_?(\d+)$`).FindStringSubmatch(f[6]); u != nil {
				m.Version += "_" + u[1]
			}
		}
	}
	return m, true
}

// splitCPE splits on ":" but not on "\:".
func splitCPE(s string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == ':' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	return append(out, cur.String())
}

func cpeUnescape(s string) string {
	return strings.ToLower(strings.NewReplacer(`\`, "").Replace(s))
}

func fromKEV(it nvdItem) CVE {
	c := CVE{ID: it.CveID, KEV: true, Description: it.ShortDescription,
		Ransomware: strings.EqualFold(it.KnownRansomwareUse, "Known")}
	if t, err := time.Parse("2006-01-02", it.DateAdded); err == nil {
		c.KEVAdded = &t
	}
	c.KEVProduct = kevKey(it.VendorProject, it.Product)
	return c
}

// kevKey turns CISA's free-text names into the vendor:product shape:
// "Apache" "Log4j2" -> "apache:log4j2".
func kevKey(vendor, product string) string {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		return strings.Join(strings.Fields(strings.NewReplacer("/", " ", ",", " ").Replace(s)), "_")
	}
	v, p := norm(vendor), norm(product)
	if v == "" || p == "" {
		return ""
	}
	return v + ":" + p
}

// Validate checks a CVE id (used by the API).
func ValidCVEID(id string) bool { return cveIDRe.MatchString(id) }

func (c CVE) String() string {
	return fmt.Sprintf("%s (CVSS %s)", c.ID, strconv.FormatFloat(c.CVSS, 'f', 1, 64))
}

func jsonUnmarshalLoose(b []byte, v any) error { return json.Unmarshal(b, v) }
