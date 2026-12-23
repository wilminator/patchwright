// Package directscan finds a server's available updates from vendor data
// instead of the server's own updater, and keeps the newest result per
// server. Ubuntu servers are compared with the synced repository indexes;
// Windows servers get Microsoft's signed offline scan package (wsusscn2.cab)
// and the Windows Update Agent scans against it without any update service.
package directscan

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/wilminator/patchwright/internal/cveindex"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/repoindex"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// Migrations holds this package's goose SQL migrations (01300+).
//
//go:embed migrations/*.sql
var Migrations embed.FS

// MigrationsTable is this package's goose version table.
const MigrationsTable = "goose_directscan_version"

// JobKind is the job kind of one server's direct scan.
const JobKind model.JobKind = "direct_scan"

// Item is one available update found directly.
type Item struct {
	Name      string `json:"name"`
	Installed string `json:"installed,omitempty"`
	Available string `json:"available,omitempty"`
	KB        string `json:"kb,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Security  bool   `json:"security"`
	Source    string `json:"source,omitempty"` // repository, for Linux
	// CVEs the update fixes, when Microsoft CVE data has been synced.
	CVEs []cveindex.KBCVE `json:"cves,omitempty"`
}

// Result is the stored outcome for a server.
type Result struct {
	ServerID  int64     `json:"server_id"`
	ScannedAt time.Time `json:"scanned_at"`
	Source    string    `json:"source"`
	Updates   []Item    `json:"updates"`
	JobID     int64     `json:"job_id"`
}

// DB is the subset of pgx we use.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store keeps results.
type Store struct{ DB DB }

// Save replaces a server's result.
func (s *Store) Save(ctx context.Context, r Result) error {
	b, err := json.Marshal(r.Updates)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, `INSERT INTO direct_scans (server_id, scanned_at, source, updates, job_id) VALUES ($1, now(), $2, $3, $4)
		ON CONFLICT (server_id) DO UPDATE SET scanned_at=now(), source=$2, updates=$3, job_id=$4`,
		r.ServerID, r.Source, b, r.JobID)
	return err
}

// Get returns a server's result, or store.ErrNotFound.
func (s *Store) Get(ctx context.Context, serverID int64) (Result, error) {
	var r Result
	var b []byte
	var job *int64
	err := s.DB.QueryRow(ctx, `SELECT server_id, scanned_at, source, updates, job_id FROM direct_scans WHERE server_id=$1`, serverID).
		Scan(&r.ServerID, &r.ScannedAt, &r.Source, &b, &job)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, store.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if job != nil {
		r.JobID = *job
	}
	if err := json.Unmarshal(b, &r.Updates); err != nil {
		return r, err
	}
	if r.Updates == nil {
		r.Updates = []Item{}
	}
	return r, nil
}

// Scanner runs direct scans.
type Scanner struct {
	Store *Store
	Repos *repoindex.Service
	// ListPackages returns a server's inventory from its last scan.
	ListPackages func(ctx context.Context, serverID int64, q string) ([]model.Package, error)
	// CabDir keeps the downloaded offline scan package. CabURL overrides
	// Microsoft's address; CabMaxAge is how old a cached copy may be (a day
	// by default).
	// CVEs adds the CVEs each Windows update fixes (nil: none).
	CVEs      *cveindex.Store
	CabDir    string
	CabURL    string
	CabMaxAge time.Duration
	HTTP      *http.Client
}

// Run scans one server and stores the result.
func (s *Scanner) Run(ctx context.Context, t transport.Transport, srv model.Server, jobID int64, out io.Writer) (Result, error) {
	if out == nil {
		out = io.Discard
	}
	res := Result{ServerID: srv.ID, JobID: jobID}
	switch srv.OSFamily {
	case "windows":
		res.Source = "windows_offline"
		items, err := s.windows(ctx, t, srv, out)
		if err != nil {
			return res, err
		}
		res.Updates = items
	case "linux":
		res.Source = "repo_index"
		pkgs, err := s.ListPackages(ctx, srv.ID, "")
		if err != nil {
			return res, err
		}
		ups, err := s.Repos.UpdatesFor(ctx, srv, pkgs)
		if err != nil {
			return res, err
		}
		fmt.Fprintf(out, "Compared %d installed packages with the synced repository indexes\n", len(pkgs))
		for _, u := range ups {
			res.Updates = append(res.Updates, Item{Name: u.Name, Installed: u.Installed, Available: u.Available, Source: u.Repository})
		}
	default:
		return res, errors.New("server OS is unknown: run a scan first")
	}
	if res.Updates == nil {
		res.Updates = []Item{}
	}
	fmt.Fprintf(out, "%d updates found\n", len(res.Updates))
	return res, s.Store.Save(ctx, res)
}

func (s *Scanner) windows(ctx context.Context, t transport.Transport, srv model.Server, out io.Writer) ([]Item, error) {
	path, err := s.ensureCab(ctx, out)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fmt.Fprintf(out, "Copying the offline scan package to %s\n", srv.Name)
	if err := osdriver.PutWindowsScanCab(ctx, t, f); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "Scanning against the package (no update service is contacted)\n")
	ups, err := osdriver.OfflineScanWindows(ctx, t)
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(ups))
	for _, u := range ups {
		items = append(items, Item{Name: u.Title, KB: u.KB, Severity: u.Severity, Security: u.Security})
	}
	if s.CVEs != nil {
		var kbs []string
		for _, it := range items {
			if it.KB != "" {
				kbs = append(kbs, strings.ToUpper(it.KB))
			}
		}
		if m, err := s.CVEs.CVEsForKBs(ctx, kbs); err == nil {
			for i := range items {
				kb := strings.ToUpper(items[i].KB)
				if !strings.HasPrefix(kb, "KB") {
					kb = "KB" + kb
				}
				items[i].CVEs = m[kb]
			}
		}
	}
	return items, nil
}

// ensureCab returns the path of a recent copy of the offline scan package,
// downloading it when there is none or it is old.
func (s *Scanner) ensureCab(ctx context.Context, out io.Writer) (string, error) {
	if s.CabDir == "" {
		return "", errors.New("no directory is set for the offline scan package")
	}
	if err := os.MkdirAll(s.CabDir, 0o750); err != nil {
		return "", err
	}
	path := filepath.Join(s.CabDir, "wsusscn2.cab")
	maxAge := s.CabMaxAge
	if maxAge == 0 {
		maxAge = 24 * time.Hour
	}
	if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) < maxAge {
		return path, nil
	}
	url := s.CabURL
	if url == "" {
		url = osdriver.WindowsScanCabURL
	}
	fmt.Fprintf(out, "Downloading Microsoft's offline scan package\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	c := s.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(s.CabDir, "wsusscn2-*.part")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	const maxCab = 3 << 30
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxCab+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > maxCab || n == 0 {
		return "", fmt.Errorf("the scan package has an unexpected size (%d bytes)", n)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return path, nil
}
