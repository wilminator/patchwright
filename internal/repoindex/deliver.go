package repoindex

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"

	"github.com/wilminator/patchwright/internal/jobs"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
)

// MaxDeliverPackages bounds one delivery request.
const MaxDeliverPackages = 100

// DeliveredFile is one package fetched and cached for installation.
type DeliveredFile struct {
	model.InstallFile
	Size int64 `json:"size_bytes"`
}

// Deliver downloads the named updates straight from the vendor mirror,
// verifies each against the signed index, and stores them in the patch
// cache. It returns the files an install job can use (InstallParams.Files).
// Files already in the cache are not downloaded again.
func (s *Service) Deliver(ctx context.Context, cache jobs.PatchCache, ups []ServerUpdate, names []string) ([]DeliveredFile, error) {
	if cache == nil {
		return nil, errors.New("the patch cache is not available")
	}
	if len(names) == 0 {
		return nil, errors.New("name at least one package")
	}
	if len(names) > MaxDeliverPackages {
		return nil, fmt.Errorf("at most %d packages at a time", MaxDeliverPackages)
	}
	by := map[string]ServerUpdate{}
	for _, u := range ups {
		by[u.Name] = u
	}
	f := &Fetcher{}
	if s.HTTP != nil {
		f.HTTP = s.HTTP.HTTP
	}
	var out []DeliveredFile
	for _, n := range names {
		u, ok := by[n]
		if !ok {
			return nil, fmt.Errorf("no update found for %q", n)
		}
		file := fmt.Sprintf("%s_%s_%s.deb", u.Name, u.Version, u.Arch)
		if u.Format == "rpm" {
			// rpm file names come from the signed index; keep only the base name.
			file = path.Base(u.Filename)
		}
		if !osdriver.ValidStageFile(file) {
			return nil, fmt.Errorf("%s: package file name %q is not plain", n, file)
		}
		cf := jobs.CacheFile{SHA256: u.SHA256, Name: file, Size: u.SizeBytes, Package: u.Name, Version: u.Version, Arch: u.Arch}
		has, err := cache.Has(ctx, u.SHA256)
		if err != nil {
			return nil, err
		}
		if !has {
			if err := s.fetchToCache(ctx, f, cache, cf, u); err != nil {
				return nil, fmt.Errorf("%s: %w", n, err)
			}
		}
		out = append(out, DeliveredFile{InstallFile: model.InstallFile{SHA256: u.SHA256, Name: file, Package: u.Name, Version: u.Version, Arch: u.Arch}, Size: u.SizeBytes})
	}
	return out, nil
}

func (s *Service) fetchToCache(ctx context.Context, f *Fetcher, cache jobs.PatchCache, cf jobs.CacheFile, u ServerUpdate) error {
	tmp, err := os.CreateTemp("", "pw-deb-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	p := DebPackage{Name: u.Name, Filename: u.Filename, Size: u.SizeBytes, SHA256: u.SHA256}
	if err := f.FetchPackage(ctx, u.BaseURL, p, tmp); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		return err
	}
	return cache.Store(ctx, cf, tmp)
}
