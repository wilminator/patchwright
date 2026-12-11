package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ImportResult says what a feed update did.
type ImportResult struct {
	Kind    string  `json:"kind"` // nvd | kev
	Read    int     `json:"read"`
	Stored  int     `json:"stored"`
	Skipped int     `json:"skipped_below_min_cvss"`
	MinCVSS float64 `json:"min_cvss"`
}

// DefaultMinCVSS is the lowest score stored from NVD: Mike's threshold for
// "worth hunting for". KEV entries are always stored.
const DefaultMinCVSS = 7.0

// UpsertCVE stores one CVE. NVD data replaces the score, text and product
// statements but keeps the KEV flag; KEV data sets the flag and keeps NVD's
// score and statements, creating a stub when NVD data has not arrived.
func (s *Store) UpsertCVE(ctx context.Context, c CVE) error {
	matches, _ := json.Marshal(nonNilMatches(c.Matches))
	if c.KEV {
		_, err := s.DB.Exec(ctx, `INSERT INTO cve_entries (id, description, kev, kev_added, ransomware, products)
			VALUES ($1,$2,true,$3,$4,$5)
			ON CONFLICT (id) DO UPDATE SET kev=true, kev_added=EXCLUDED.kev_added, ransomware=EXCLUDED.ransomware,
			  description=CASE WHEN cve_entries.description='' THEN EXCLUDED.description ELSE cve_entries.description END,
			  products=(SELECT array_agg(DISTINCT x) FROM unnest(cve_entries.products || EXCLUDED.products) x),
			  updated_at=now()`,
			c.ID, c.Description, c.KEVAdded, c.Ransomware, c.Products())
		return err
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO cve_entries (id, published, cvss, severity, description, products, matches)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (id) DO UPDATE SET published=EXCLUDED.published, cvss=EXCLUDED.cvss,
		  severity=EXCLUDED.severity, description=EXCLUDED.description,
		  products=(SELECT array_agg(DISTINCT x) FROM unnest(cve_entries.products || EXCLUDED.products) x),
		  matches=EXCLUDED.matches, updated_at=now()`,
		c.ID, c.Published, c.CVSS, c.Severity, c.Description, nonNilStrings(c.Products()), matches)
	return err
}

func nonNilMatches(m []CPEMatch) []CPEMatch {
	if m == nil {
		return []CPEMatch{}
	}
	return m
}

// SaveSync records a feed update's time and counts.
func (s *Store) SaveSync(ctx context.Context, kind string, count int, errMsg string) error {
	col, cnt := "nvd_at", "nvd_count"
	if kind == "kev" {
		col, cnt = "kev_at", "kev_count"
	}
	_, err := s.DB.Exec(ctx, fmt.Sprintf(`INSERT INTO cve_sync (id, %[1]s, %[2]s, last_error) VALUES (1, now(), $1, $2)
		ON CONFLICT (id) DO UPDATE SET %[1]s=now(), %[2]s=EXCLUDED.%[2]s, last_error=EXCLUDED.last_error`, col, cnt), count, errMsg)
	return err
}

// SyncStatus summarises the stored feed data.
type SyncStatus struct {
	NVDAt     *time.Time `json:"nvd_at"`
	KEVAt     *time.Time `json:"kev_at"`
	NVDCount  int        `json:"nvd_count"`
	KEVCount  int        `json:"kev_count"`
	LastError string     `json:"last_error"`
	CVEs      int        `json:"cves"`
	Running   bool       `json:"running"`
}

// Status returns the stored feed summary.
func (s *Store) Status(ctx context.Context) (SyncStatus, error) {
	var st SyncStatus
	err := s.DB.QueryRow(ctx, `SELECT nvd_at, kev_at, nvd_count, kev_count, last_error FROM cve_sync WHERE id = 1`).
		Scan(&st.NVDAt, &st.KEVAt, &st.NVDCount, &st.KEVCount, &st.LastError)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return st, err
	}
	err = s.DB.QueryRow(ctx, `SELECT count(*) FROM cve_entries`).Scan(&st.CVEs)
	return st, err
}

// RecomputeRisk rebuilds discovery_version_risk for the given definitions
// (all of them when ids is empty): for every distinct version found, the CVEs
// whose statements for the definition's products contain it.
func (s *Store) RecomputeRisk(ctx context.Context, ids []int64) error {
	defs, err := s.ListDefinitions(ctx, DefFilter{})
	if err != nil {
		return err
	}
	want := map[int64]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for _, d := range defs {
		if (len(want) > 0 && !want[d.ID]) || len(d.CPEs) == 0 {
			continue
		}
		if err := s.recomputeDef(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) recomputeDef(ctx context.Context, d Definition) error {
	vrows, err := s.DB.Query(ctx, `SELECT DISTINCT version FROM discovery_findings WHERE definition_id=$1 AND version <> ''`, d.ID)
	if err != nil {
		return err
	}
	var versions []string
	for vrows.Next() {
		var v string
		if err := vrows.Scan(&v); err != nil {
			vrows.Close()
			return err
		}
		versions = append(versions, v)
	}
	vrows.Close()
	if err := vrows.Err(); err != nil {
		return err
	}
	crows, err := s.DB.Query(ctx, `SELECT id, cvss, kev, matches FROM cve_entries WHERE products && $1`, d.CPEs)
	if err != nil {
		return err
	}
	var cves []CVE
	for crows.Next() {
		var c CVE
		var raw []byte
		if err := crows.Scan(&c.ID, &c.CVSS, &c.KEV, &raw); err != nil {
			crows.Close()
			return err
		}
		_ = json.Unmarshal(raw, &c.Matches)
		cves = append(cves, c)
	}
	crows.Close()
	if err := crows.Err(); err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM discovery_version_risk WHERE definition_id=$1`, d.ID); err != nil {
		return err
	}
	for _, v := range versions {
		var hit []string
		var max float64
		kev := 0
		for _, c := range cves {
			if c.AffectsVersion(d.CPEs, v) {
				hit = append(hit, c.ID)
				if c.CVSS > max {
					max = c.CVSS
				}
				if c.KEV {
					kev++
				}
			}
		}
		if len(hit) == 0 {
			continue
		}
		sort.Strings(hit)
		if _, err := tx.Exec(ctx, `INSERT INTO discovery_version_risk (definition_id, version, cve_count, max_cvss, kev_count, cve_ids)
			VALUES ($1,$2,$3,$4,$5,$6)`, d.ID, v, len(hit), max, kev, hit); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// CVEsFor lists the CVEs a discovered version may be affected by.
func (s *Store) CVEsFor(ctx context.Context, defID int64, version string) ([]CVE, error) {
	d, err := s.GetDefinition(ctx, defID)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT id, published, cvss, severity, description, kev, matches
		FROM cve_entries WHERE products && $1 ORDER BY cvss DESC, id`, d.CPEs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVE{}
	for rows.Next() {
		var c CVE
		var raw []byte
		if err := rows.Scan(&c.ID, &c.Published, &c.CVSS, &c.Severity, &c.Description, &c.KEV, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &c.Matches)
		if c.AffectsVersion(d.CPEs, version) {
			c.Matches = nil // keep the answer small
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// Suggestion is a product the feed names that no definition covers.
type Suggestion struct {
	Product     string   `json:"product"` // vendor:product
	CVEs        int      `json:"cves"`
	MaxCVSS     float64  `json:"max_cvss"`
	KEV         int      `json:"kev"`
	Latest      string   `json:"latest"`
	Examples    []string `json:"examples"`
	Description string   `json:"description"`
}

// Suggestions ranks products in the feed that the catalog does not cover:
// exploited-in-the-wild first, then by score and count. Only CVEs published
// (or added to KEV) in the last `years`, and scoring at least minCVSS or
// listed in KEV, count.
func (s *Store) Suggestions(ctx context.Context, years int, minCVSS float64, limit int) ([]Suggestion, error) {
	defs, err := s.ListDefinitions(ctx, DefFilter{})
	if err != nil {
		return nil, err
	}
	since := time.Now().AddDate(-years, 0, 0)
	rows, err := s.DB.Query(ctx, `SELECT p, count(*), max(cvss), count(*) FILTER (WHERE kev),
			max(coalesce(published, kev_added::timestamptz)), (array_agg(id ORDER BY kev DESC, cvss DESC))[1:3],
			(array_agg(description ORDER BY kev DESC, cvss DESC))[1]
		FROM (SELECT unnest(products) AS p, id, cvss, kev, published, kev_added, description FROM cve_entries
		      WHERE coalesce(published, kev_added::timestamptz) >= $1 AND (cvss >= $2 OR kev)) x
		GROUP BY p ORDER BY count(*) FILTER (WHERE kev) DESC, max(cvss) DESC, count(*) DESC LIMIT 2000`, since, minCVSS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Suggestion{}
	for rows.Next() {
		var sg Suggestion
		var latest time.Time
		if err := rows.Scan(&sg.Product, &sg.CVEs, &sg.MaxCVSS, &sg.KEV, &latest, &sg.Examples, &sg.Description); err != nil {
			return nil, err
		}
		if coveredBy(sg.Product, defs) {
			continue
		}
		sg.Latest = latest.Format("2006-01-02")
		if len(sg.Description) > 200 {
			sg.Description = sg.Description[:200]
		}
		out = append(out, sg)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

func alnum(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// coveredBy is deliberately generous: a product counts as covered when a
// definition names it as a cpe, or the product part appears in a
// definition's key or name ("log4j2" vs "log4j"). Hiding a few real gaps is
// better than suggesting what is already there.
func coveredBy(prod string, defs []Definition) bool {
	_, p, _ := strings.Cut(prod, ":")
	ap := alnum(p)
	for _, d := range defs {
		for _, c := range d.CPEs {
			if c == prod {
				return true
			}
		}
		if len(ap) >= 4 {
			hay := alnum(d.Key + d.Name)
			if strings.Contains(hay, ap) || strings.HasPrefix(ap, alnum(d.Key)) && len(alnum(d.Key)) >= 4 {
				return true
			}
			for _, c := range d.CPEs {
				if _, cp, _ := strings.Cut(c, ":"); len(alnum(cp)) >= 4 && (strings.HasPrefix(ap, alnum(cp)) || strings.HasPrefix(alnum(cp), ap)) {
					return true
				}
			}
		}
	}
	return false
}
