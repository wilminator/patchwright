package baseline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/store"
)

// CacheFile is one cached package file.
type CacheFile struct {
	SHA256  string `json:"sha256"`
	Name    string `json:"name"`
	Package string `json:"package"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Size    int64  `json:"size"`
}

// CacheStats summarizes the patch cache.
type CacheStats struct {
	Files    int   `json:"files"`
	Bytes    int64 `json:"bytes"`
	MaxBytes int64 `json:"max_bytes"` // 0 = no limit
}

// ErrCacheFull means a file would take the cache over its quota.
var ErrCacheFull = errors.New("the patch cache is full (raise its size limit or let unused files be removed)")

// Cache keeps package files that baseline revisions reference. Files are
// stored once by checksum in Storage (the same backends as artifacts) and
// are deleted only when no revision references them.
type Cache struct {
	Store   *Store
	Storage artifacts.Storage
	// MaxBytes limits the total size (0 = unlimited).
	MaxBytes int64
	// KeepRevisions keeps the files of only each baseline's newest N
	// revisions (0 = all revisions).
	KeepRevisions int
}

// cacheKey is the first 128 bits of the checksum: the storage backends accept
// 32 hex characters.
func cacheKey(sha string) string { return strings.ToLower(sha)[:32] }

// Has reports whether the file is cached.
func (c *Cache) Has(ctx context.Context, sha string) (bool, error) {
	var n int
	err := c.Store.DB.QueryRow(ctx, `SELECT count(*) FROM baseline_cache_files WHERE sha256 = $1`, sha).Scan(&n)
	return n > 0, err
}

type hashReader struct {
	r io.Reader
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func (h *hashReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.h.Write(p[:n])
	h.n += int64(n)
	return n, err
}

// Stats returns the number and total size of cached files.
func (c *Cache) Stats(ctx context.Context) (CacheStats, error) {
	st := CacheStats{MaxBytes: c.MaxBytes}
	err := c.Store.DB.QueryRow(ctx, `SELECT count(*), COALESCE(sum(size_bytes), 0) FROM baseline_cache_files`).Scan(&st.Files, &st.Bytes)
	return st, err
}

// Put stores a file, checking its size and checksum while it is written.
// Nothing remains when they do not match. A file that is already cached is
// not stored again.
func (c *Cache) Put(ctx context.Context, f CacheFile, r io.Reader) error {
	if len(f.SHA256) != 64 {
		return errors.New("a SHA-256 checksum is required")
	}
	if has, err := c.Has(ctx, f.SHA256); err != nil || has {
		return err
	}
	if c.MaxBytes > 0 {
		st, err := c.Stats(ctx)
		if err != nil {
			return err
		}
		if st.Bytes+f.Size > c.MaxBytes {
			return ErrCacheFull
		}
	}
	hr := &hashReader{r: r, h: sha256.New()}
	if _, err := c.Storage.Save(ctx, cacheKey(f.SHA256), hr); err != nil {
		return err
	}
	if got := hex.EncodeToString(hr.h.Sum(nil)); got != strings.ToLower(f.SHA256) || (f.Size > 0 && hr.n != f.Size) {
		_ = c.Storage.Delete(ctx, cacheKey(f.SHA256))
		return fmt.Errorf("%s changed in transit (checksum %s, %d bytes)", f.Name, got, hr.n)
	}
	_, err := c.Store.DB.Exec(ctx, `INSERT INTO baseline_cache_files (sha256, name, package, version, arch, size_bytes)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, f.SHA256, f.Name, f.Package, f.Version, f.Arch, hr.n)
	return err
}

// Open returns a cached file's bytes.
func (c *Cache) Open(ctx context.Context, sha string) (io.ReadCloser, error) {
	return c.Storage.Open(ctx, cacheKey(sha))
}

// Ref records that a revision uses the files.
func (c *Cache) Ref(ctx context.Context, baselineID int64, rev int, files []CacheFile) error {
	for _, f := range files {
		if _, err := c.Store.DB.Exec(ctx, `INSERT INTO baseline_cache_refs (baseline_id, rev, sha256)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, baselineID, rev, f.SHA256); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// ForRevisions returns the files referenced by the given revisions.
func (s *Store) CacheForRevision(ctx context.Context, baselineID int64, rev int) ([]CacheFile, error) {
	rows, err := s.DB.Query(ctx, `SELECT f.sha256, f.name, f.package, f.version, f.arch, f.size_bytes
		FROM baseline_cache_refs r JOIN baseline_cache_files f USING (sha256)
		WHERE r.baseline_id = $1 AND r.rev = $2 ORDER BY f.name`, baselineID, rev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CacheFile
	for rows.Next() {
		var f CacheFile
		if err := rows.Scan(&f.SHA256, &f.Name, &f.Package, &f.Version, &f.Arch, &f.Size); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GC drops references of revisions older than KeepRevisions, then deletes
// every file that nothing references. It returns the files and bytes freed.
func (c *Cache) GC(ctx context.Context) (files int, bytes int64, err error) {
	if c.KeepRevisions > 0 {
		if _, err = c.Store.DB.Exec(ctx, `DELETE FROM baseline_cache_refs r
			WHERE r.rev <= (SELECT max(rev) FROM baseline_revisions v WHERE v.baseline_id = r.baseline_id AND v.approved) - $1`, c.KeepRevisions); err != nil {
			return
		}
	}
	rows, err := c.Store.DB.Query(ctx, `DELETE FROM baseline_cache_files f
		WHERE NOT EXISTS (SELECT 1 FROM baseline_cache_refs r WHERE r.sha256 = f.sha256)
		RETURNING f.sha256, f.size_bytes`)
	if err != nil {
		return
	}
	var gone []string
	for rows.Next() {
		var sha string
		var n int64
		if err = rows.Scan(&sha, &n); err != nil {
			rows.Close()
			return
		}
		gone = append(gone, sha)
		bytes += n
	}
	rows.Close()
	for _, sha := range gone {
		if derr := c.Storage.Delete(ctx, cacheKey(sha)); derr != nil && err == nil {
			err = derr
		}
	}
	return len(gone), bytes, err
}

// --- staging status ---

// Staging is how far staging got on one server.
type Staging struct {
	ServerID   int64    `json:"server_id"`
	BaselineID int64    `json:"baseline_id"`
	Rev        int      `json:"rev"`
	Total      int      `json:"total"`
	Done       int      `json:"done"`
	Failures   []string `json:"failures"`
}

// SetStaged records the outcome of staging a revision on a server.
func (c *Cache) SetStaged(ctx context.Context, serverID, baselineID int64, rev, total, done int, failures []string) error {
	raw, _ := json.Marshal(failures)
	_, err := c.Store.DB.Exec(ctx, `INSERT INTO baseline_staging (server_id, baseline_id, rev, total, done, failures)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (server_id, baseline_id) DO UPDATE SET rev = $3, total = $4, done = $5, failures = $6, updated_at = now()`,
		serverID, baselineID, rev, total, done, raw)
	return mapErr(err)
}

// ListStaging returns the staging status of a baseline's servers.
func (s *Store) ListStaging(ctx context.Context, baselineID int64) ([]Staging, error) {
	rows, err := s.DB.Query(ctx, `SELECT server_id, baseline_id, rev, total, done, failures
		FROM baseline_staging WHERE baseline_id = $1 ORDER BY server_id`, baselineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Staging{}
	for rows.Next() {
		var st Staging
		var raw []byte
		if err := rows.Scan(&st.ServerID, &st.BaselineID, &st.Rev, &st.Total, &st.Done, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &st.Failures)
		out = append(out, st)
	}
	return out, rows.Err()
}

var _ = store.ErrNotFound
