package repoindex

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/openpgp" //nolint:staticcheck // frozen but sufficient to verify repository signatures

	"github.com/wilminator/patchwright/internal/osdriver"
)

// RPMPackage is one package of a yum/dnf repository's primary index.
type RPMPackage struct {
	Name     string
	Arch     string
	Version  string // [epoch:]version-release
	Filename string // location href, relative to the repository root
	Size     int64
	SHA256   string
}

// RPMSource names one yum/dnf repository (the directory holding repodata/).
type RPMSource struct {
	BaseURL string // for example https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os
}

// repomd.xml: <data type="primary"><checksum type="sha256">..</checksum>
// <open-checksum .../><location href="repodata/..-primary.xml.gz"/><size>N</size></data>
type repomd struct {
	Data []struct {
		Type     string `xml:"type,attr"`
		Checksum struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"checksum"`
		Location struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
		Size int64 `xml:"size"`
	} `xml:"data"`
}

// RepomdPrimary is where the primary package index is and how to check it.
type RepomdPrimary struct {
	Href   string
	SHA256 string
	Size   int64
}

// ParseRepomd finds the primary index in repomd.xml.
func ParseRepomd(data []byte) (RepomdPrimary, error) {
	var m repomd
	if err := xml.Unmarshal(data, &m); err != nil {
		return RepomdPrimary{}, err
	}
	for _, d := range m.Data {
		if d.Type != "primary" {
			continue
		}
		if d.Checksum.Type != "sha256" || d.Location.Href == "" {
			return RepomdPrimary{}, errors.New("repomd.xml: the primary index has no sha256 checksum or location")
		}
		return RepomdPrimary{Href: d.Location.Href, SHA256: strings.TrimSpace(d.Checksum.Value), Size: d.Size}, nil
	}
	return RepomdPrimary{}, errors.New("repomd.xml lists no primary index")
}

// ParseRPMPrimary reads a primary.xml (uncompressed) package index. Only
// packages with a sha256 checksum are kept.
func ParseRPMPrimary(r io.Reader) ([]RPMPackage, error) {
	dec := xml.NewDecoder(r)
	var out []RPMPackage
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "package" {
			continue
		}
		var p struct {
			Name    string `xml:"name"`
			Arch    string `xml:"arch"`
			Version struct {
				Epoch string `xml:"epoch,attr"`
				Ver   string `xml:"ver,attr"`
				Rel   string `xml:"rel,attr"`
			} `xml:"version"`
			Checksum struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"checksum"`
			Size struct {
				Package int64 `xml:"package,attr"`
			} `xml:"size"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		}
		if err := dec.DecodeElement(&p, &se); err != nil {
			return nil, err
		}
		if p.Checksum.Type != "sha256" || p.Name == "" {
			continue
		}
		ver := p.Version.Ver + "-" + p.Version.Rel
		if e, _ := strconv.Atoi(p.Version.Epoch); e > 0 {
			ver = p.Version.Epoch + ":" + ver
		}
		out = append(out, RPMPackage{Name: p.Name, Arch: p.Arch, Version: ver, Filename: p.Location.Href,
			Size: p.Size.Package, SHA256: strings.TrimSpace(p.Checksum.Value)})
	}
}

// RPMUpdate is a newer version found in a repository index.
type RPMUpdate struct {
	Name      string
	Arch      string
	Installed string
	Available RPMPackage
}

// FindRPMUpdates returns the newest repository version of each installed
// package (matched on name and architecture) that is newer than installed.
func FindRPMUpdates(installed []InstalledPackage, pkgs []RPMPackage) []RPMUpdate {
	type key struct{ name, arch string }
	have := map[key]string{}
	for _, p := range installed {
		k := key{p.Name, p.Arch}
		if cur, ok := have[k]; !ok || osdriver.CompareRPM(p.Version, cur) > 0 {
			have[k] = p.Version
		}
	}
	best := map[key]RPMUpdate{}
	for _, p := range pkgs {
		k := key{p.Name, p.Arch}
		iv, ok := have[k]
		if !ok || osdriver.CompareRPM(p.Version, iv) <= 0 {
			continue
		}
		if cur, ok := best[k]; ok && osdriver.CompareRPM(cur.Available.Version, p.Version) >= 0 {
			continue
		}
		best[k] = RPMUpdate{Name: p.Name, Arch: p.Arch, Installed: iv, Available: p}
	}
	out := make([]RPMUpdate, 0, len(best))
	for _, u := range best {
		out = append(out, u)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].Name < out[j-1].Name || (out[j].Name == out[j-1].Name && out[j].Arch < out[j-1].Arch)); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// VerifyRepomd checks the detached signature (repomd.xml.asc, armored or
// binary) of repomd.xml against a keyring.
func VerifyRepomd(repomdXML, sig, keyring []byte) error {
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(keyring))
	if err != nil {
		ring, err = openpgp.ReadKeyRing(bytes.NewReader(keyring))
		if err != nil {
			return fmt.Errorf("read keyring: %w", err)
		}
	}
	if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN")) {
		_, err = openpgp.CheckArmoredDetachedSignature(ring, bytes.NewReader(repomdXML), bytes.NewReader(sig))
	} else {
		_, err = openpgp.CheckDetachedSignature(ring, bytes.NewReader(repomdXML), bytes.NewReader(sig))
	}
	if err != nil {
		return fmt.Errorf("repomd.xml signature: %w", err)
	}
	return nil
}

// FetchRPMIndex downloads repodata/repomd.xml and its signature, verifies
// the signature against the keyring, then downloads the primary index,
// checks its size and SHA-256 against repomd.xml and parses it. Only gzip
// compressed primary indexes are read.
func (f *Fetcher) FetchRPMIndex(ctx context.Context, s RPMSource) ([]RPMPackage, error) {
	base := strings.TrimRight(s.BaseURL, "/") + "/"
	md, err := f.get(ctx, base+"repodata/repomd.xml", 8<<20)
	if err != nil {
		return nil, err
	}
	sig, err := f.get(ctx, base+"repodata/repomd.xml.asc", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("the repository publishes no signature for repomd.xml: %w", err)
	}
	if err := VerifyRepomd(md, sig, f.Keyring); err != nil {
		return nil, err
	}
	prim, err := ParseRepomd(md)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(prim.Href, ".gz") {
		return nil, fmt.Errorf("primary index %s is not gzip compressed; only gzip is supported", prim.Href)
	}
	data, err := f.get(ctx, base+strings.TrimLeft(prim.Href, "/"), maxIndexBytes)
	if err != nil {
		return nil, err
	}
	rel := &Release{Files: map[string]ReleaseFile{prim.Href: {Path: prim.Href, SHA256: prim.SHA256, Size: int64(len(data))}}}
	if prim.Size > 0 && prim.Size != int64(len(data)) {
		return nil, fmt.Errorf("%s: size %d, repomd.xml says %d", prim.Href, len(data), prim.Size)
	}
	if err := rel.CheckFile(prim.Href, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return ParseRPMPrimary(zr)
}
