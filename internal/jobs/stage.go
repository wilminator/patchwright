package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/osdriver"
	"github.com/wilminator/patchwright/internal/transport"
)

// CacheFile describes a package file for the patch cache.
type CacheFile struct {
	SHA256  string
	Name    string
	Size    int64
	Package string
	Version string
	Arch    string
}

// PatchCache keeps copies of package files that baselines reference.
// internal/baseline implements it.
type PatchCache interface {
	// Has reports whether a file with this checksum is cached.
	Has(ctx context.Context, sha256 string) (bool, error)
	// Store saves a file after checking its size and checksum. It
	// refuses (with an error) when the cache quota would be exceeded.
	Store(ctx context.Context, f CacheFile, r io.Reader) error
	// Open returns a cached file.
	Open(ctx context.Context, sha256 string) (io.ReadCloser, error)
	// Ref records that a baseline revision uses the files (so they are kept).
	Ref(ctx context.Context, baselineID int64, rev int, files []CacheFile) error
	// Progress records the outcome of staging one revision on one server.
	Staged(ctx context.Context, serverID, baselineID int64, rev int, total, done int, failures []string) error
}

// SetPatchCache turns on caching of staged packages and installs from the
// cache. Without it a stage job only downloads, and a job that names cache
// files fails.
func (r *Runner) SetPatchCache(c PatchCache) {
	r.mu.Lock()
	r.cache = c
	r.mu.Unlock()
}

func (r *Runner) patchCache() PatchCache {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cache
}

// StageParams is the payload of a stage job.
type StageParams struct {
	Items      []osdriver.StageItem `json:"items"`
	BaselineID int64                `json:"baseline_id,omitempty"`
	Rev        int                  `json:"rev,omitempty"`
	// Capture copies the downloaded files into the patch cache (Linux).
	Capture bool `json:"capture,omitempty"`
}

// StageJobResult is the result stored on a stage job.
type StageJobResult struct {
	Staged   int                  `json:"staged"`
	Total    int                  `json:"total"`
	Failed   []osdriver.StageFail `json:"failed,omitempty"`
	Files    int                  `json:"files"`
	Captured int                  `json:"captured"`
	Skipped  int                  `json:"skipped_cached"`
}

// MaxCacheFileBytes bounds one captured file.
const MaxCacheFileBytes = 512 << 20

func stageHandler(r *Runner) Handler {
	return func(ctx context.Context, job model.Job, env *Env) (any, error) {
		var p StageParams
		if err := json.Unmarshal(job.Params, &p); err != nil || len(p.Items) == 0 {
			return nil, fmt.Errorf("bad stage params: %v", err)
		}
		env.SetPhase(model.PhasePreparing)
		srv, err := env.Store.GetServer(ctx, job.ServerID)
		if err != nil {
			return nil, err
		}
		raw, err := env.Connect(ctx, srv)
		if err != nil {
			return nil, err
		}
		defer raw.Close()
		t := env.Stream(raw)
		info, d, err := pickDriver(ctx, env, raw)
		if err != nil {
			return nil, err
		}
		if info.Family == "windows" {
			ctx = windowsUpdateContext(ctx, env, srv.ID)
		}
		if err := checkSubscription(ctx, env, info, raw); err != nil {
			return nil, err
		}
		st, ok := d.(osdriver.Stager)
		if !ok {
			return nil, fmt.Errorf("%s cannot stage packages", d.Name())
		}
		env.Logf("staging %d package(s) with %s", len(p.Items), d.Name())
		sr, serr := st.Stage(env.WithProgress(ctx), t, p.Items)
		res := StageJobResult{Total: len(p.Items), Failed: sr.Failed, Files: len(sr.Files)}
		res.Staged = len(p.Items) - len(sr.Failed)
		cache := r.patchCache()
		var failures []string
		for _, f := range sr.Failed {
			failures = append(failures, f.Item.Name+" "+f.Item.Version+": "+f.Error)
		}
		if serr == nil && p.Capture && cache != nil && len(sr.Files) > 0 {
			var refs []CacheFile
			for i, f := range sr.Files {
				env.ReportProgress(osdriver.Progress{Phase: model.PhaseDownloading, Current: i + 1, Total: len(sr.Files), Item: "copying " + f.Name, Percent: -1})
				cf := CacheFile{SHA256: f.SHA256, Name: f.Name, Size: f.Size, Package: f.Package, Version: f.Version, Arch: f.Arch}
				has, err := cache.Has(ctx, f.SHA256)
				if err != nil {
					failures = append(failures, "cache: "+err.Error())
					break
				}
				if has {
					res.Skipped++
				} else if err := captureFile(ctx, raw, cache, cf); err != nil {
					failures = append(failures, "cache "+f.Name+": "+err.Error())
					continue
				} else {
					res.Captured++
				}
				refs = append(refs, cf)
			}
			if p.BaselineID > 0 && len(refs) > 0 {
				if err := cache.Ref(ctx, p.BaselineID, p.Rev, refs); err != nil {
					failures = append(failures, "cache refs: "+err.Error())
				}
			}
		}
		if cache != nil && p.BaselineID > 0 {
			_ = cache.Staged(context.WithoutCancel(ctx), srv.ID, p.BaselineID, p.Rev, res.Total, res.Staged, failures)
		}
		if serr != nil {
			return res, serr
		}
		if len(sr.Failed) > 0 {
			return res, fmt.Errorf("%d of %d package(s) could not be staged: %s", len(sr.Failed), res.Total, strings.Join(failures, "; "))
		}
		return res, nil
	}
}

// captureChunk is how much of a file one command reads. A multiple of 3 so
// each chunk's base64 has no padding in the middle.
const captureChunkBlocks = 3 // MiB per command

// captureFile copies one staged file from the host into the cache in
// chunks, so no command returns more than a few MiB, and the cache checks
// the checksum.
func captureFile(ctx context.Context, t transport.Transport, cache PatchCache, f CacheFile) error {
	if f.Size > MaxCacheFileBytes {
		return fmt.Errorf("%d bytes is over the %d byte limit", f.Size, MaxCacheFileBytes)
	}
	pr, pw := io.Pipe()
	go func() {
		var rerr error
		defer func() { pw.CloseWithError(rerr) }()
		path := osdriver.StageDir + "/" + f.Name
		for skip := 0; int64(skip)*(1<<20) < f.Size; skip += captureChunkBlocks {
			res, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true,
				Script: "dd if='" + path + "' bs=1048576 skip=" + strconv.Itoa(skip) + " count=" + strconv.Itoa(captureChunkBlocks) + " 2>/dev/null | base64"})
			if err == nil && res.ExitCode != 0 {
				err = fmt.Errorf("reading %s exited %d", f.Name, res.ExitCode)
			}
			if err != nil {
				rerr = err
				return
			}
			b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(res.Stdout)), ""))
			if err != nil {
				rerr = err
				return
			}
			if _, err := pw.Write(b); err != nil {
				rerr = err
				return
			}
		}
	}()
	err := cache.Store(ctx, f, pr)
	pr.CloseWithError(err) // unblocks the producer if Store stopped early
	return err
}

// installFromCache copies cached files to the host's stage directory and
// installs them with the driver's file installer.
func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

func installFromCache(ctx context.Context, env *Env, t transport.Transport, d osdriver.Driver, files []model.InstallFile) (osdriver.InstallResult, error) {
	var res osdriver.InstallResult
	cache := env.runner.patchCache()
	fi, ok := d.(osdriver.FileInstaller)
	if cache == nil || !ok {
		return res, errors.New("this build or driver cannot install from the patch cache")
	}
	if _, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true,
		Script: "mkdir -p " + osdriver.StageDir + " && chmod 700 " + osdriver.StageDir}); err != nil {
		return res, err
	}
	var names []string
	for i, f := range files {
		// Names and hashes become part of shell commands below; refuse
		// anything but plain package file names and a hex digest.
		if !osdriver.ValidStageFile(f.Name) || !validSHA256(f.SHA256) {
			return res, fmt.Errorf("refusing cached file %q: its name or hash is not plain", f.Name)
		}
		env.ReportProgress(osdriver.Progress{Phase: model.PhaseDownloading, Current: i + 1, Total: len(files), Item: f.Name, Percent: -1})
		rc, err := cache.Open(ctx, f.SHA256)
		if err != nil {
			return res, fmt.Errorf("cache file %s: %w", f.Name, err)
		}
		// Put writes as the login user; the file is moved into the root-owned
		// directory by the install command's sudo.
		tmp := "/tmp/patchwright-" + f.SHA256[:16] + "-" + f.Name
		err = t.Put(ctx, tmp, rc, 0o600)
		rc.Close()
		if err != nil {
			return res, fmt.Errorf("upload %s: %w", f.Name, err)
		}
		if r, err := t.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true,
			Script: "sha256sum '" + tmp + "' | grep -q '^" + f.SHA256 + " ' && mv -f '" + tmp + "' '" + osdriver.StageDir + "/" + f.Name + "'"}); err != nil || r.ExitCode != 0 {
			return res, fmt.Errorf("%s did not arrive intact", f.Name)
		}
		names = append(names, f.Name)
	}
	env.SetPhase(model.PhaseInstalling)
	err := fi.InstallFiles(ctx, t, names)
	for _, f := range files {
		u := model.Update{Name: f.Package, NewVersion: f.Version, Arch: f.Arch}
		if err == nil {
			res.Installed = append(res.Installed, u)
		} else {
			res.Failed = append(res.Failed, u)
		}
	}
	return res, err
}
