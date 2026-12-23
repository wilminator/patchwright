package cveindex

import (
	"encoding/json"
	"io"
	"strings"
)

// DefaultMSRCURL is Microsoft's CVRF API (one security update guide per
// month, named like 2024-Nov). Send Accept: application/json.
const DefaultMSRCURL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf"

// KBCVE says that a Windows update (KB) fixes a CVE.
type KBCVE struct {
	KB        string  `json:"kb"` // for example KB5048654
	CVE       string  `json:"cve"`
	Title     string  `json:"title"`
	CVSS      float64 `json:"cvss"`
	Exploited bool    `json:"exploited"`
}

// ParseMSRC reads one month's MSRC CVRF document (JSON) and returns the
// CVE-to-KB links of its security updates. Remediations of type 2 (Vendor
// Fix) carry the KB number as their description.
func ParseMSRC(r io.Reader) ([]KBCVE, error) {
	var doc struct {
		Vulnerability []struct {
			CVE   string `json:"CVE"`
			Title struct {
				Value string `json:"Value"`
			} `json:"Title"`
			CVSSScoreSets []struct {
				BaseScore float64 `json:"BaseScore"`
			} `json:"CVSSScoreSets"`
			Threats []struct {
				Type        int `json:"Type"`
				Description struct {
					Value string `json:"Value"`
				} `json:"Description"`
			} `json:"Threats"`
			Remediations []struct {
				Type        int `json:"Type"`
				Description struct {
					Value string `json:"Value"`
				} `json:"Description"`
			} `json:"Remediations"`
		} `json:"Vulnerability"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, err
	}
	var out []KBCVE
	for _, v := range doc.Vulnerability {
		if !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		var score float64
		for _, s := range v.CVSSScoreSets {
			if s.BaseScore > score {
				score = s.BaseScore
			}
		}
		exploited := false
		for _, th := range v.Threats {
			if th.Type == 1 && strings.Contains(th.Description.Value, "Exploited:Yes") {
				exploited = true
			}
		}
		seen := map[string]bool{}
		for _, rem := range v.Remediations {
			kb := strings.TrimSpace(rem.Description.Value)
			if rem.Type != 2 || kb == "" || strings.ContainsAny(kb, " /:") {
				continue
			}
			if !strings.HasPrefix(strings.ToUpper(kb), "KB") {
				kb = "KB" + kb
			}
			kb = strings.ToUpper(kb)
			if seen[kb] {
				continue
			}
			seen[kb] = true
			out = append(out, KBCVE{KB: kb, CVE: v.CVE, Title: v.Title.Value, CVSS: score, Exploited: exploited})
		}
	}
	return out, nil
}
