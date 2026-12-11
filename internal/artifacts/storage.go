package artifacts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// Storage holds artifact file bytes. Metadata lives in Postgres; the bytes
// live here, addressed by an opaque key. It is an interface so a later
// S3/Azure Blob backend can replace the local directory without touching
// the API or the deploy job.
type Storage interface {
	// Save stores r under key and returns the number of bytes written. On
	// error nothing must remain under key.
	Save(ctx context.Context, key string, r io.Reader) (int64, error)
	// Open returns the stored bytes. The caller closes it.
	Open(ctx context.Context, key string) (io.ReadSeekCloser, error)
	// Delete removes key. Deleting a missing key is not an error.
	Delete(ctx context.Context, key string) error
}

// DefaultDir is used when PATCHWRIGHT_ARTIFACT_DIR is unset. In the
// container image this should be a mounted volume.
const DefaultDir = "/var/lib/patchwright/artifacts"

// LocalDir stores artifacts as files in one directory.
type LocalDir struct{ Dir string }

// NewLocalDirFromEnv uses PATCHWRIGHT_ARTIFACT_DIR or DefaultDir and
// creates the directory (0700: installers may be licensed software).
func NewLocalDirFromEnv() (*LocalDir, error) {
	dir := os.Getenv("PATCHWRIGHT_ARTIFACT_DIR")
	if dir == "" {
		dir = DefaultDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("artifact dir: %w", err)
	}
	return &LocalDir{Dir: dir}, nil
}

// keyRe restricts keys to what NewKey produces, so a key can never be a
// path like "../../etc/passwd".
var keyRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

// NewKey returns a random storage key. Keys are random rather than the
// SHA-256 because the hash is only known after the upload finishes, and we
// stream straight to storage instead of buffering.
func NewKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (l *LocalDir) path(key string) (string, error) {
	if !keyRe.MatchString(key) {
		return "", fmt.Errorf("invalid storage key %q", key)
	}
	return filepath.Join(l.Dir, key), nil
}

// Save writes to a temporary file and renames it into place, so a crashed
// or aborted upload never leaves a half-written file under a real key.
func (l *LocalDir) Save(ctx context.Context, key string, r io.Reader) (int64, error) {
	dst, err := l.path(key)
	if err != nil {
		return 0, err
	}
	// The server wires LocalDir directly from config, so the directory
	// may not exist yet on a fresh volume.
	if err := os.MkdirAll(l.Dir, 0o700); err != nil {
		return 0, fmt.Errorf("artifact dir: %w", err)
	}
	tmp, err := os.CreateTemp(l.Dir, ".upload-*")
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, ctxReader{ctx, r})
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return n, err
	}
	return n, nil
}

func (l *LocalDir) Open(_ context.Context, key string) (io.ReadSeekCloser, error) {
	p, err := l.path(key)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

func (l *LocalDir) Delete(_ context.Context, key string) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ctxReader stops a long copy when the request is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
