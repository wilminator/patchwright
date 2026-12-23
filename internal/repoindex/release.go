package repoindex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/openpgp"           //nolint:staticcheck // frozen but sufficient to verify archive signatures
	"golang.org/x/crypto/openpgp/clearsign" //nolint:staticcheck
)

// ReleaseFile is one entry of a Release file's SHA256 list.
type ReleaseFile struct {
	Path   string
	SHA256 string
	Size   int64
}

// Release is a verified Debian/Ubuntu InRelease file.
type Release struct {
	Suite, Codename, Version string
	Files                    map[string]ReleaseFile // by path relative to the suite directory
}

// VerifyInRelease checks the clear-signed InRelease data against a keyring
// (binary OpenPGP, for example ubuntu-archive-keyring.gpg) and parses it.
// It fails when no key in the keyring made a valid signature.
func VerifyInRelease(data, keyring []byte) (*Release, error) {
	block, _ := clearsign.Decode(data)
	if block == nil {
		return nil, errors.New("InRelease is not a clear-signed message")
	}
	ring, err := openpgp.ReadKeyRing(bytes.NewReader(keyring))
	if err != nil {
		// Some keyrings are ASCII-armored.
		var aerr error
		ring, aerr = openpgp.ReadArmoredKeyRing(bytes.NewReader(keyring))
		if aerr != nil {
			return nil, fmt.Errorf("read keyring: %w", err)
		}
	}
	if _, err := openpgp.CheckDetachedSignature(ring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body); err != nil {
		return nil, fmt.Errorf("InRelease signature: %w", err)
	}
	return parseRelease(block.Plaintext)
}

func parseRelease(text []byte) (*Release, error) {
	rel := &Release{Files: map[string]ReleaseFile{}}
	inSHA := false
	for _, line := range strings.Split(string(text), "\n") {
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if !inSHA {
				continue
			}
			f := strings.Fields(line)
			if len(f) != 3 {
				continue
			}
			size, _ := strconv.ParseInt(f[1], 10, 64)
			rel.Files[f[2]] = ReleaseFile{Path: f[2], SHA256: f[0], Size: size}
			continue
		}
		inSHA = false
		k, v, _ := strings.Cut(line, ":")
		switch k {
		case "Suite":
			rel.Suite = strings.TrimSpace(v)
		case "Codename":
			rel.Codename = strings.TrimSpace(v)
		case "Version":
			rel.Version = strings.TrimSpace(v)
		case "SHA256":
			inSHA = true
		}
	}
	if len(rel.Files) == 0 {
		return nil, errors.New("Release lists no SHA256 hashes")
	}
	return rel, nil
}

// CheckFile verifies downloaded index data (the file as listed in the
// Release, for example "main/binary-amd64/Packages.gz") against the Release.
func (r *Release) CheckFile(path string, data io.Reader) error {
	want, ok := r.Files[path]
	if !ok {
		return fmt.Errorf("%s is not listed in the Release file", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, data)
	if err != nil {
		return err
	}
	if n != want.Size {
		return fmt.Errorf("%s: size %d, Release says %d", path, n, want.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want.SHA256 {
		return fmt.Errorf("%s: checksum mismatch", path)
	}
	return nil
}
