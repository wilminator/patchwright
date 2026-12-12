package discovery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Default feed locations.
const (
	DefaultNVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// ImportFeed reads a feed file (NVD API 2.0 JSON or the CISA KEV catalog)
// into the database. NVD entries scoring below minCVSS are skipped; KEV
// entries are always kept. It does not rebuild the version risk: call
// RecomputeRisk afterwards.
func (s *Store) ImportFeed(ctx context.Context, r io.Reader, minCVSS float64) (ImportResult, error) {
	res := ImportResult{MinCVSS: minCVSS}
	kind, err := ParseFeed(r, func(c CVE) error {
		res.Read++
		if !c.KEV && c.CVSS < minCVSS {
			res.Skipped++
			return nil
		}
		if err := s.UpsertCVE(ctx, c); err != nil {
			return err
		}
		res.Stored++
		return nil
	})
	res.Kind = kind
	if err != nil {
		return res, err
	}
	return res, s.SaveSyncAdd(ctx, kind, res.Stored)
}

// SaveSyncAdd records an import: KEV replaces the count, NVD adds to it.
func (s *Store) SaveSyncAdd(ctx context.Context, kind string, stored int) error {
	if kind == "kev" {
		return s.SaveSync(ctx, kind, stored, "")
	}
	st, err := s.Status(ctx)
	if err != nil {
		return err
	}
	return s.SaveSync(ctx, "nvd", st.NVDCount+stored, "")
}

// Feed fetches CVE data from the internet.
type Feed struct {
	HTTP   *http.Client
	NVDURL string
	KEVURL string
	APIKey string
	Pause  time.Duration // between NVD requests; 0 = 6.5 s (no key) or 0.8 s (key)
	Log    io.Writer
}

func (f *Feed) client() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (f *Feed) logf(format string, a ...any) {
	if f.Log != nil {
		fmt.Fprintf(f.Log, format+"\n", a...)
	}
}

func (f *Feed) get(ctx context.Context, u string, auth bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "patchwright-cve-feed")
	if auth && f.APIKey != "" {
		req.Header.Set("apiKey", f.APIKey)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s %s", redact(u), resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

func redact(u string) string {
	if i := strings.Index(u, "?"); i > 0 {
		return u[:i]
	}
	return u
}

// SyncKEV downloads the CISA catalog.
func (f *Feed) SyncKEV(ctx context.Context, st *Store) (ImportResult, error) {
	u := f.KEVURL
	if u == "" {
		u = DefaultKEVURL
	}
	resp, err := f.get(ctx, u, false)
	if err != nil {
		return ImportResult{}, err
	}
	defer resp.Body.Close()
	return st.ImportFeed(ctx, resp.Body, 0)
}

// SyncNVD downloads every CVE that names one of the products (vendor:product)
// and scores at least minCVSS, a product at a time, 2000 per page.
func (f *Feed) SyncNVD(ctx context.Context, st *Store, products []string, minCVSS float64) (ImportResult, error) {
	base := f.NVDURL
	if base == "" {
		base = DefaultNVDURL
	}
	pause := f.Pause
	if pause == 0 {
		pause = 6500 * time.Millisecond
		if f.APIKey != "" {
			pause = 800 * time.Millisecond
		}
	}
	var total ImportResult
	total.Kind, total.MinCVSS = "nvd", minCVSS
	first := true
	for _, p := range products {
		for start := 0; ; {
			if !first {
				select {
				case <-time.After(pause):
				case <-ctx.Done():
					return total, ctx.Err()
				}
			}
			first = false
			q := url.Values{}
			q.Set("virtualMatchString", "cpe:2.3:a:"+p)
			q.Set("resultsPerPage", "2000")
			q.Set("startIndex", strconv.Itoa(start))
			resp, err := f.get(ctx, base+"?"+q.Encode(), true)
			if err != nil {
				return total, fmt.Errorf("%s: %w", p, err)
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
			resp.Body.Close()
			if err != nil {
				return total, fmt.Errorf("%s: %w", p, err)
			}
			var page struct {
				Total   int `json:"totalResults"`
				PerPage int `json:"resultsPerPage"`
			}
			if err := jsonUnmarshalLoose(body, &page); err != nil {
				return total, fmt.Errorf("%s: %w", p, err)
			}
			res := ImportResult{MinCVSS: minCVSS}
			_, err = ParseFeed(strings.NewReader(string(body)), func(c CVE) error {
				res.Read++
				if c.CVSS < minCVSS {
					res.Skipped++
					return nil
				}
				res.Stored++
				return st.UpsertCVE(ctx, c)
			})
			if err != nil {
				return total, fmt.Errorf("%s: %w", p, err)
			}
			total.Read += res.Read
			total.Stored += res.Stored
			total.Skipped += res.Skipped
			f.logf("%s: %d CVEs read, %d kept (>= %.1f)", p, res.Read, res.Stored, minCVSS)
			start += page.PerPage
			if page.PerPage == 0 || start >= page.Total {
				break
			}
		}
	}
	return total, st.SaveSync(ctx, "nvd", total.Stored, "")
}

// CVEService runs feed updates in the background, one at a time.
type CVEService struct {
	Store *Store
	Feed  *Feed

	mu      sync.Mutex
	running bool
}

// Running reports whether an update is in progress.
func (c *CVEService) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Start begins an update (KEV, then NVD for every enabled definition that
// has CPEs, then the version risk) unless one is running. It returns false
// when one is.
func (c *CVEService) Start(minCVSS float64, onDone func(error)) bool {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return false
	}
	c.running = true
	c.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		err := c.run(ctx, minCVSS)
		if err != nil {
			_ = c.Store.SaveSyncError(context.Background(), err.Error())
		}
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
		if onDone != nil {
			onDone(err)
		}
	}()
	return true
}

func (c *CVEService) run(ctx context.Context, minCVSS float64) error {
	if _, err := c.Feed.SyncKEV(ctx, c.Store); err != nil {
		return fmt.Errorf("CISA KEV: %w", err)
	}
	defs, err := c.Store.ListDefinitions(ctx, DefFilter{EnabledOnly: true})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var products []string
	for _, d := range defs {
		for _, p := range d.CPEs {
			if !seen[p] {
				seen[p] = true
				products = append(products, p)
			}
		}
	}
	if _, err := c.Feed.SyncNVD(ctx, c.Store, products, minCVSS); err != nil {
		return fmt.Errorf("NVD: %w", err)
	}
	return c.Store.RecomputeRisk(ctx, nil)
}

// SaveSyncError records the last failure without touching counts.
func (s *Store) SaveSyncError(ctx context.Context, msg string) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO cve_sync (id, last_error) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET last_error = EXCLUDED.last_error`, msg)
	return err
}
