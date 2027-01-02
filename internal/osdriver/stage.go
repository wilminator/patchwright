package osdriver

// Staging: downloading exact package versions to a directory on the host
// without installing anything, and installing packages from local files.
// Version baselines use it to pre-position a revision and to keep a copy of
// every package in the patch cache.

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// StageDir is where staged package files are kept on a Linux host.
const StageDir = "/var/lib/patchwright/stage"

// StageItem names one package version to download.
type StageItem struct {
	Name    string `json:"name"`
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version"`
}

// StagedFile is one downloaded package file.
type StagedFile struct {
	Name   string `json:"name"` // file name inside StageDir
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Package, Version and Arch come from the package's own metadata.
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
	Arch    string `json:"arch,omitempty"`
}

// StageFail is one item that could not be downloaded.
type StageFail struct {
	Item  StageItem `json:"item"`
	Error string    `json:"error"`
}

// StageResult says what a Stage call did.
type StageResult struct {
	Files  []StagedFile `json:"files"`
	Failed []StageFail  `json:"failed"`
}

// Stager downloads package versions without installing them.
type Stager interface {
	Stage(ctx context.Context, t transport.Transport, items []StageItem) (StageResult, error)
}

// FileInstaller installs package files that are already on the host (in
// StageDir). Dependencies still come from the host's repositories.
type FileInstaller interface {
	InstallFiles(ctx context.Context, t transport.Transport, files []string) error
}

var stageVersion = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+:~-]*$`)

// ValidStageFile reports whether name is an acceptable package file name to
// stage on a host (plain characters, .deb or .rpm). Callers must check a
// name with it before putting the name into a command.
func ValidStageFile(name string) bool { return stageFile.MatchString(name) }

// apt writes a version's epoch colon as %3a (cryptsetup_2%3a2.7.0-1ubuntu4.4_amd64.deb), so % is allowed;
// every command that uses a file name single-quotes it.
var stageFile = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+:~@%-]*\.(deb|rpm)$`)

func validateStage(items []StageItem) error {
	for _, it := range items {
		if err := linuxValidateNames([]string{it.Name}); err != nil {
			return err
		}
		if !stageVersion.MatchString(it.Version) {
			return fmt.Errorf("invalid version %q", it.Version)
		}
		if it.Arch != "" && !stageVersion.MatchString(it.Arch) {
			return fmt.Errorf("invalid architecture %q", it.Arch)
		}
	}
	return nil
}

// stageListScript prints "sha256 size file package version arch" for every
// package file in dir, reading name, version and architecture from the
// package itself (dpkg-deb or rpm).
func stageListScript(dir string) string {
	return fmt.Sprintf(`for f in %[1]s/*.deb %[1]s/*.rpm; do
  [ -f "$f" ] || continue
  case "$f" in
    *.deb) meta=$(dpkg-deb -f "$f" Package Version Architecture 2>/dev/null | sed 's/^[A-Za-z-]*: //' | tr '\n' ' ') ;;
    *) meta=$(rpm -qp --qf '%%{NAME} %%{EPOCHNUM}:%%{VERSION}-%%{RELEASE} %%{ARCH}' "$f" 2>/dev/null) ;;
  esac
  printf '%%s %%s %%s %%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(wc -c < "$f" | tr -d ' ')" "$(basename "$f")" "$meta"
done`, dir)
}

// NormalizeVersion drops an epoch of 0 so "0:1.2-3" and "1.2-3" compare equal.
func NormalizeVersion(v string) string { return strings.TrimPrefix(v, "0:") }

// ParseStageList parses stageListScript output.
func ParseStageList(out string) []StagedFile {
	var files []StagedFile
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || len(f[0]) != 64 {
			continue
		}
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || !stageFile.MatchString(f[2]) {
			continue
		}
		sf := StagedFile{Name: f[2], Size: n, SHA256: f[0]}
		if len(f) >= 6 {
			sf.Package, sf.Version, sf.Arch = f[3], NormalizeVersion(f[4]), f[5]
		}
		files = append(files, sf)
	}
	return files
}

// linuxStage runs one download command per item, so a version that is not
// available fails only itself, then lists the files in StageDir.
func linuxStage(ctx context.Context, t transport.Transport, items []StageItem, pre string, cmd func(StageItem) string, post string) (StageResult, error) {
	var res StageResult
	if err := validateStage(items); err != nil {
		return res, err
	}
	if _, err := linuxRun(ctx, t, "mkdir -p "+StageDir+" && chmod 700 "+StageDir+"\n"+pre, true, 0); err != nil {
		return res, err
	}
	for i, it := range items {
		ReportProgress(ctx, Progress{Phase: model.PhaseDownloading, Current: i + 1, Total: len(items),
			Item: it.Name + " " + it.Version, Percent: -1})
		if _, err := linuxRun(ctx, t, cmd(it), true, 0); err != nil {
			res.Failed = append(res.Failed, StageFail{Item: it, Error: err.Error()})
		}
	}
	if post != "" {
		if _, err := linuxRun(ctx, t, post, true, 0); err != nil {
			return res, err
		}
	}
	out, err := linuxRun(ctx, t, stageListScript(StageDir), true, 0)
	if err != nil {
		return res, err
	}
	res.Files = ParseStageList(string(out.Stdout))
	return res, nil
}

// --- apt ---

func aptSpec(it StageItem) string {
	n := it.Name
	if it.Arch != "" {
		n += ":" + it.Arch
	}
	return linuxQuote(n + "=" + it.Version)
}

func (aptDriver) Stage(ctx context.Context, t transport.Transport, items []StageItem) (StageResult, error) {
	return linuxStage(ctx, t, items, "mkdir -p "+StageDir+"/partial\n", func(it StageItem) string {
		return aptEnv + "apt-get -y -q " + aptOpts + " -o Dir::Cache::archives=" + StageDir + " --download-only install " + aptSpec(it)
	}, "")
}

func (aptDriver) InstallFiles(ctx context.Context, t transport.Transport, files []string) error {
	args, err := stagePaths(files)
	if err != nil {
		return err
	}
	_, err = linuxRunTo(ctx, t, aptEnv+"apt-get -y -q "+aptOpts+" install "+args, true, linuxProgressWriter(ctx, "apt", len(files)), 0)
	return err
}

// --- dnf / yum ---

func rpmSpec(it StageItem) string {
	n := it.Name + "-" + it.Version
	if it.Arch != "" {
		n += "." + it.Arch
	}
	return linuxQuote(n)
}

func (d rpmDriver) Stage(ctx context.Context, t transport.Transport, items []StageItem) (StageResult, error) {
	return linuxStage(ctx, t, items, "", func(it StageItem) string {
		return d.f.name + " -y install --downloadonly --downloaddir=" + StageDir + " " + rpmSpec(it)
	}, "")
}

func (d rpmDriver) InstallFiles(ctx context.Context, t transport.Transport, files []string) error {
	args, err := stagePaths(files)
	if err != nil {
		return err
	}
	_, err = linuxRunTo(ctx, t, d.f.name+" -y install "+args, true, linuxProgressWriter(ctx, d.f.name, len(files)), 0)
	return err
}

// --- zypper ---

func (zypperDriver) Stage(ctx context.Context, t transport.Transport, items []StageItem) (StageResult, error) {
	// zypper keeps downloads in its own cache; copy the ones that appeared
	// during this run.
	pre := "touch " + StageDir + "/.marker\n"
	return linuxStage(ctx, t, items, pre, func(it StageItem) string {
		return "zypper -n install --download-only " + linuxQuote(it.Name+"="+it.Version)
	}, "find /var/cache/zypp/packages -name '*.rpm' -newer "+StageDir+"/.marker -exec cp -f -t "+StageDir+" {} +")
}

func (zypperDriver) InstallFiles(ctx context.Context, t transport.Transport, files []string) error {
	args, err := stagePaths(files)
	if err != nil {
		return err
	}
	_, err = linuxRunTo(ctx, t, "zypper -n install "+args, true, nil, 0)
	return err
}

// stagePaths turns file names into quoted absolute paths inside StageDir.
func stagePaths(files []string) (string, error) {
	var q []string
	for _, f := range files {
		if !stageFile.MatchString(f) {
			return "", fmt.Errorf("invalid package file name %q", f)
		}
		q = append(q, linuxQuote(StageDir+"/"+f))
	}
	if len(q) == 0 {
		return "", fmt.Errorf("no package files to install")
	}
	return strings.Join(q, " "), nil
}

// --- windows ---

// Stage downloads updates (by KB number or title) with the Windows Update
// Agent and installs nothing. Files is empty: Windows keeps what it
// downloads in its own store.
func (d *windowsDriver) Stage(ctx context.Context, t transport.Transport, items []StageItem) (StageResult, error) {
	var names []string
	for _, it := range items {
		names = append(names, it.Name)
	}
	params := winInstallParams{Packages: names, DownloadOnly: true, Source: winSourceParam(WindowsUpdateSourceFrom(ctx))}
	raw, err := d.runSystemTask(ctx, t, "install-worker", "Stage", params, winProgress(ctx))
	if err != nil {
		return StageResult{}, err
	}
	r, err := ParseWindowsInstallResult(raw)
	var res StageResult
	staged := map[string]bool{}
	for _, u := range r.Installed {
		staged[strings.ToLower(u.KB)], staged[strings.ToLower(u.Name)] = true, true
	}
	for _, it := range items {
		if !staged[strings.ToLower(it.Name)] {
			res.Failed = append(res.Failed, StageFail{Item: it, Error: "not downloaded"})
		}
	}
	return res, err
}
