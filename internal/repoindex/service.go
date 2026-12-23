package repoindex

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// Service syncs sources and works out which updates a server could get from
// them, without involving the server's own package manager.
type Service struct {
	Store *Store
	// HTTP is the client for vendor downloads (nil: http.DefaultClient).
	HTTP *Fetcher
	Log  *slog.Logger
}

func (s *Service) fetcherFor(src Source) (*Fetcher, error) {
	var kr []byte
	if src.Kind == "rpm" {
		kr = []byte(src.KeyringPEM)
	} else {
		var ok bool
		kr, ok = Keyring(src.Keyring)
		if !ok {
			return nil, fmt.Errorf("source %s: unknown keyring %q", src.Name, src.Keyring)
		}
	}
	f := &Fetcher{Keyring: kr}
	if s.HTTP != nil {
		f.HTTP = s.HTTP.HTTP
	}
	return f, nil
}

// SyncSource fetches, verifies and stores one source.
func (s *Service) SyncSource(ctx context.Context, src Source) error {
	f, err := s.fetcherFor(src)
	if err != nil {
		_ = s.Store.SetSyncError(ctx, src.ID, err.Error())
		return err
	}
	return s.Store.Sync(ctx, f, src)
}

// SyncAll syncs every enabled source and returns the first error (all are
// attempted).
func (s *Service) SyncAll(ctx context.Context) error {
	srcs, err := s.Store.ListSources(ctx, true)
	if err != nil {
		return err
	}
	var first error
	for _, src := range srcs {
		if err := s.SyncSource(ctx, src); err != nil {
			if s.Log != nil {
				s.Log.Warn("repo sync failed", "source", src.Name, "err", err)
			}
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// Run syncs every enabled source now and then every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_ = s.SyncAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ServerUpdate is one update Patchwright found for a server on its own.
type ServerUpdate struct {
	Name       string `json:"name"`
	Arch       string `json:"arch"`
	Installed  string `json:"installed"`
	Available  string `json:"available"`
	Repository string `json:"repository"`
	Filename   string `json:"filename"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	// BaseURL is the mirror the file comes from (not sent to clients).
	BaseURL string `json:"-"`
	Version string `json:"-"`
	Format  string `json:"-"` // "deb" or "rpm"
}

// UpdatesFor compares a server's installed packages with every enabled source
// that serves its OS. Only packages of the dpkg kind are considered.
func (s *Service) UpdatesFor(ctx context.Context, srv model.Server, pkgs []model.Package) ([]ServerUpdate, error) {
	srcs, err := s.Store.ListSources(ctx, true)
	if err != nil {
		return nil, err
	}
	indexes := map[string][]DebPackage{}
	type rpmSrc struct {
		Source
		pk []RPMPackage
	}
	var rpmIdx []rpmSrc
	bases := map[string]string{}
	for _, src := range srcs {
		if src.OSID != srv.OSID || src.OSVersion != srv.OSVersion {
			continue
		}
		if src.Kind == "rpm" {
			pk, err := s.Store.RPMPackages(ctx, src.ID)
			if err != nil {
				return nil, err
			}
			rpmIdx = append(rpmIdx, rpmSrc{src, pk})
			continue
		}
		idx, err := s.Store.Packages(ctx, src.ID, src.Suite)
		if err != nil {
			return nil, err
		}
		for k, v := range idx {
			indexes[src.Name+":"+k] = v
			bases[src.Name+":"+k] = src.BaseURL
		}
	}
	var inst []InstalledPackage
	for _, p := range pkgs {
		if p.Source == "dpkg" {
			inst = append(inst, InstalledPackage{Name: p.Name, Version: p.Version, Arch: p.Arch})
		}
	}
	var out []ServerUpdate
	var rinst []InstalledPackage
	for _, p := range pkgs {
		if p.Source == "rpm" {
			rinst = append(rinst, InstalledPackage{Name: p.Name, Version: p.Version, Arch: p.Arch})
		}
	}
	for _, rs := range rpmIdx {
		for _, u := range FindRPMUpdates(rinst, rs.pk) {
			out = append(out, ServerUpdate{Name: u.Name, Arch: u.Arch, Installed: u.Installed, Available: u.Available.Version,
				Repository: rs.Name, Filename: u.Available.Filename, SizeBytes: u.Available.Size, SHA256: u.Available.SHA256,
				BaseURL: rs.BaseURL, Version: u.Available.Version, Format: "rpm"})
		}
	}
	for _, u := range FindDebUpdates(inst, indexes) {
		out = append(out, ServerUpdate{Name: u.Name, Arch: u.Arch, Installed: u.Installed, Available: u.Available.Version,
			Repository: u.Repository, Filename: u.Available.Filename, SizeBytes: u.Available.Size, SHA256: u.Available.SHA256,
			BaseURL: bases[u.Repository], Version: u.Available.Version})
	}
	return out, nil
}
