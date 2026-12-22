// Package cveindex reads CVE data (CVE List V5 records and OSV advisories)
// and matches it against installed package versions.
package cveindex

import (
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/repoindex"
)

// CVE is the merged view of one vulnerability.
type CVE struct {
	ID          string
	Description string
	Published   string
	CVSS        float64
	KEV         bool
	Exploit     bool // a public exploit is known (for example Exploit-DB)
}

// ParseV5 reads one CVE List V5 record (a single JSON file).
func ParseV5(r io.Reader) (CVE, error) {
	var rec struct {
		Meta struct {
			ID        string `json:"cveId"`
			State     string `json:"state"`
			Published string `json:"datePublished"`
		} `json:"cveMetadata"`
		Containers struct {
			// ADP holds enrichment from other parties (CISA, NVD); real
			// records often carry their CVSS only there.
			ADP []struct {
				Metrics []map[string]json.RawMessage `json:"metrics"`
			} `json:"adp"`
			CNA struct {
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics []map[string]json.RawMessage `json:"metrics"`
			} `json:"cna"`
		} `json:"containers"`
	}
	if err := json.NewDecoder(r).Decode(&rec); err != nil {
		return CVE{}, err
	}
	c := CVE{ID: rec.Meta.ID, Published: rec.Meta.Published}
	for _, d := range rec.Containers.CNA.Descriptions {
		if c.Description == "" || strings.HasPrefix(d.Lang, "en") {
			c.Description = d.Value
		}
	}
	all := rec.Containers.CNA.Metrics
	for _, a := range rec.Containers.ADP {
		all = append(all, a.Metrics...)
	}
	for _, m := range all {
		for k, raw := range m {
			if !strings.HasPrefix(k, "cvssV") { // skip "other" and similar
				continue
			}
			var v struct {
				BaseScore float64 `json:"baseScore"`
			}
			if json.Unmarshal(raw, &v) == nil && v.BaseScore > c.CVSS {
				c.CVSS = v.BaseScore
			}
		}
	}
	return c, nil
}

// Merge combines records for the same ID: non-empty text wins, scores and
// flags take the highest/any value.
func Merge(recs ...CVE) map[string]CVE {
	out := map[string]CVE{}
	for _, r := range recs {
		c := out[r.ID]
		c.ID = r.ID
		if c.Description == "" {
			c.Description = r.Description
		}
		if c.Published == "" {
			c.Published = r.Published
		}
		if r.CVSS > c.CVSS {
			c.CVSS = r.CVSS
		}
		c.KEV = c.KEV || r.KEV
		c.Exploit = c.Exploit || r.Exploit
		out[r.ID] = c
	}
	return out
}

// Fix says an advisory fixed a CVE in a package at a version (dpkg syntax).
type Fix struct {
	CVE      string
	Advisory string // for example USN-1234-1
	Package  string
	Fixed    string
}

// ParseOSV reads one OSV advisory (as published for Ubuntu and Debian) and
// returns one Fix per CVE alias and affected package that has a "fixed" event.
func ParseOSV(r io.Reader) ([]Fix, error) {
	var a struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if err := json.NewDecoder(r).Decode(&a); err != nil {
		return nil, err
	}
	cves := []string{}
	for _, al := range a.Aliases {
		if strings.HasPrefix(al, "CVE-") {
			cves = append(cves, al)
		}
	}
	if strings.HasPrefix(a.ID, "CVE-") {
		cves = append(cves, a.ID)
	}
	var out []Fix
	for _, af := range a.Affected {
		for _, rg := range af.Ranges {
			for _, ev := range rg.Events {
				if fx := ev["fixed"]; fx != "" {
					for _, c := range cves {
						out = append(out, Fix{CVE: c, Advisory: a.ID, Package: af.Package.Name, Fixed: fx})
					}
				}
			}
		}
	}
	return out, nil
}

// Finding is a CVE that affects an installed package.
type Finding struct {
	CVE       string
	Advisory  string
	Package   string
	Installed string
	FixedIn   string
}

// MatchDeb returns findings for installed deb packages older than a fix.
func MatchDeb(installed []repoindex.InstalledPackage, fixes []Fix) []Finding {
	have := map[string]string{}
	for _, p := range installed {
		have[p.Name] = p.Version
	}
	var out []Finding
	for _, f := range fixes {
		v, ok := have[f.Package]
		if ok && repoindex.CompareDeb(v, f.Fixed) < 0 {
			out = append(out, Finding{f.CVE, f.Advisory, f.Package, v, f.Fixed})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Package < out[j].Package
	})
	return out
}
