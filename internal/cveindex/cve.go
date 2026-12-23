// Package cveindex reads CVE data (CVE List V5 records and OSV advisories)
// and matches it against installed package versions.
package cveindex

import (
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/osdriver"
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
	Ecosystem string // for example Ubuntu:24.04:LTS
	CVE       string
	Advisory  string // for example USN-1234-1
	Package   string
	Fixed     string
}

// ParseOSV reads one OSV advisory as Ubuntu publishes it and returns one Fix
// per CVE and binary package that has a "fixed" event. ecosystem selects one
// release (for example "Ubuntu:24.04:LTS"); empty keeps all. OSV names the
// source package; the installable binary packages and their fixed versions
// are in ecosystem_specific.binaries, and those are what we match on.
func ParseOSV(r io.Reader, ecosystem string) ([]Fix, error) {
	var a struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Related  []string `json:"related"`
		Upstream []string `json:"upstream"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
			Specific struct {
				Binaries []struct {
					Name    string `json:"binary_name"`
					Version string `json:"binary_version"`
				} `json:"binaries"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	}
	if err := json.NewDecoder(r).Decode(&a); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var cves []string
	for _, ids := range [][]string{{a.ID}, a.Aliases, a.Related, a.Upstream} {
		for _, id := range ids {
			if strings.HasPrefix(id, "CVE-") && !seen[id] {
				seen[id] = true
				cves = append(cves, id)
			}
		}
	}
	var out []Fix
	for _, af := range a.Affected {
		if ecosystem != "" && af.Package.Ecosystem != ecosystem {
			continue
		}
		fixed := ""
		for _, rg := range af.Ranges {
			for _, ev := range rg.Events {
				if fx := ev["fixed"]; fx != "" {
					fixed = fx
				}
			}
		}
		if fixed == "" {
			continue
		}
		names := map[string]string{}
		for _, b := range af.Specific.Binaries {
			names[b.Name] = b.Version
		}
		if len(names) == 0 {
			names[af.Package.Name] = fixed
		}
		for pkg, ver := range names {
			if ver == "" {
				ver = fixed
			}
			for _, c := range cves {
				out = append(out, Fix{Ecosystem: af.Package.Ecosystem, CVE: c, Advisory: a.ID, Package: pkg, Fixed: ver})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Package < out[j].Package
	})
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

// MatchRPM returns findings for installed rpm packages older than a fix.
// Versions are "[epoch:]version-release"; packages match on name.
func MatchRPM(installed []repoindex.InstalledPackage, fixes []Fix) []Finding {
	have := map[string]string{}
	for _, p := range installed {
		if cur, ok := have[p.Name]; !ok || osdriver.CompareRPM(p.Version, cur) > 0 {
			have[p.Name] = p.Version
		}
	}
	var out []Finding
	for _, f := range fixes {
		v, ok := have[f.Package]
		if ok && osdriver.CompareRPM(v, f.Fixed) < 0 {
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
