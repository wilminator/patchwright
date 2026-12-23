package repoindex

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DebSource names one repository slice: a mirror, a suite and its components.
type DebSource struct {
	BaseURL    string   // for example https://archive.ubuntu.com/ubuntu
	Suite      string   // for example noble-security
	Components []string // for example main, universe
	Arch       string   // for example amd64
}

// maxIndexBytes caps what we read for one index, as a guard against a
// misbehaving mirror.
const maxIndexBytes = 512 << 20

// Fetcher downloads and verifies repository data.
type Fetcher struct {
	HTTP    *http.Client
	Keyring []byte // binary or armored OpenPGP keyring that signs the Release
	// verify is replaced in tests; nil means VerifyInRelease.
	verify func(data, keyring []byte) (*Release, error)
}

func (f *Fetcher) client() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	return http.DefaultClient
}

func (f *Fetcher) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// FetchIndexes downloads the signed InRelease, verifies it, and then
// downloads each component's Packages.gz, checking size and SHA-256 against
// the Release before parsing. The result is keyed "suite/component".
func (f *Fetcher) FetchIndexes(ctx context.Context, s DebSource) (map[string][]DebPackage, error) {
	base := strings.TrimRight(s.BaseURL, "/") + "/dists/" + s.Suite + "/"
	raw, err := f.get(ctx, base+"InRelease", 8<<20)
	if err != nil {
		return nil, err
	}
	verify := f.verify
	if verify == nil {
		verify = VerifyInRelease
	}
	rel, err := verify(raw, f.Keyring)
	if err != nil {
		return nil, err
	}
	out := map[string][]DebPackage{}
	for _, comp := range s.Components {
		path := comp + "/binary-" + s.Arch + "/Packages.gz"
		data, err := f.get(ctx, base+path, maxIndexBytes)
		if err != nil {
			return nil, err
		}
		if err := rel.CheckFile(path, bytes.NewReader(data)); err != nil {
			return nil, err
		}
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		pk, err := ParseDebPackages(zr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[s.Suite+"/"+comp] = pk
	}
	return out, nil
}

// FetchPackage downloads one .deb and writes it to w, failing unless it has
// the size and SHA-256 the (signed) index promised. Nothing is trusted from
// the file itself. w receives data as it arrives, so callers should write to
// a temporary file and keep it only when the error is nil.
func (f *Fetcher) FetchPackage(ctx context.Context, baseURL string, p DebPackage, w io.Writer) error {
	if p.SHA256 == "" || p.Size <= 0 {
		return fmt.Errorf("%s: index has no size or checksum", p.Name)
	}
	url := strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(p.Filename, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, p.Size+1))
	if err != nil {
		return err
	}
	if n != p.Size {
		return fmt.Errorf("%s: got %d bytes, index says %d", p.Name, n, p.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return fmt.Errorf("%s: checksum mismatch", p.Name)
	}
	return nil
}
