package winupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/wilminator/patchwright/internal/artifacts"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/winupdate/mucatalog"
)

// Import is one catalog-to-artifact download.
type Import struct {
	ID              int64      `json:"id"`
	UpdateID        string     `json:"update_id"`
	Title           string     `json:"title"`
	FileName        string     `json:"file_name"`
	URL             string     `json:"url"`
	Status          string     `json:"status"` // queued | downloading | succeeded | failed
	BytesDone       int64      `json:"bytes_done"`
	BytesTotal      int64      `json:"bytes_total"`
	ArtifactName    string     `json:"artifact_name"`
	ArtifactVersion string     `json:"artifact_version"`
	InstallCommand  string     `json:"install_command"`
	Notes           string     `json:"notes"`
	ArtifactID      *int64     `json:"artifact_id"`
	Error           string     `json:"error"`
	RequestedBy     string     `json:"requested_by"`
	CreatedAt       time.Time  `json:"created_at"`
	FinishedAt      *time.Time `json:"finished_at"`
}

// ImportRequest asks for one file of one catalog update. Everything but
// UpdateID is optional: FileURL picks a file when the update has several,
// and empty artifact fields are filled in by Suggest.
type ImportRequest struct {
	UpdateID       string `json:"update_id"`
	FileURL        string `json:"file_url,omitempty"`
	Name           string `json:"name,omitempty"`
	Version        string `json:"version,omitempty"`
	InstallCommand string `json:"install_command,omitempty"`
	Notes          string `json:"notes,omitempty"`
}

// Suggestion is the artifact Patchwright proposes for a catalog file.
type Suggestion struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InstallCommand string `json:"install_command"`
	Notes          string `json:"notes"`
}

// Install commands by file type. {file} is replaced with the quoted
// remote path by artifacts.InstallCommand, which also turns the last
// native exit code into the job's exit code (3010 = success, reboot).
//
// Why not wusa.exe for .msu? wusa refuses to run from a remote session,
// and artifact deploys run over WinRM/SSH. DISM works remotely. DISM
// accepts an .msu directly only on Windows 11 21H2 / Server 2025 and
// later (build 22000+); on older systems we expand the .msu and add its
// .cab files, servicing stack update (SSU-*) first.
const (
	msuInstall = `if ([Environment]::OSVersion.Version.Build -ge 22000) { dism.exe /online /add-package /packagepath:{file} /quiet /norestart } else { ` +
		`$x = {file} + '.d'; New-Item -ItemType Directory -Force -Path $x | Out-Null; expand.exe -F:* {file} $x | Out-Null; ` +
		`$cabs = @(Get-ChildItem -Path $x -Filter *.cab | Where-Object { $_.Name -notlike 'WSUSSCAN*' } | Sort-Object { if ($_.Name -like 'SSU-*') { 0 } else { 1 } }, Name); ` +
		`if ($cabs.Count -eq 0) { throw 'no installable .cab inside the .msu' }; ` +
		`foreach ($c in $cabs) { dism.exe /online /add-package /packagepath:$($c.FullName) /quiet /norestart; if ($LASTEXITCODE -and $LASTEXITCODE -ne 3010) { break } } }`
	cabInstall = `dism.exe /online /add-package /packagepath:{file} /quiet /norestart`
	msiInstall = `$p = Start-Process -FilePath msiexec.exe -ArgumentList '/i', {file}, '/qn', '/norestart' -Wait -PassThru; $global:LASTEXITCODE = $p.ExitCode`
	// MSRT (KB890830) takes /Q; most other catalog .exe files are
	// Office/.NET/SQL updates that take /quiet /norestart.
	mrtInstall = `$p = Start-Process -FilePath {file} -ArgumentList '/Q' -Wait -PassThru; $global:LASTEXITCODE = $p.ExitCode`
	exeInstall = `$p = Start-Process -FilePath {file} -ArgumentList '/quiet', '/norestart' -Wait -PassThru; $global:LASTEXITCODE = $p.ExitCode`
)

var (
	titleKBRe   = regexp.MustCompile(`(?i)\bKB(\d{6,7})\b`)
	archRe      = regexp.MustCompile(`(?i)[-_.](x64|amd64|arm64|x86)[-_.]`)
	titleVerRe  = regexp.MustCompile(`(?i)\bv(\d+(?:\.\d+)+)\b`)
	titleDateRe = regexp.MustCompile(`^(\d{4})-(\d{2}) `)
)

// Suggest proposes artifact fields for one file of an update. The name is
// the KB number plus the architecture when the file name says it (two
// architectures of one KB are different artifacts); the version comes
// from the title ("v5.148", or the "2026-12" release month), else today.
func Suggest(updateID, title string, f mucatalog.File, now time.Time) Suggestion {
	var s Suggestion
	kb := ""
	if m := titleKBRe.FindStringSubmatch(title); m != nil {
		kb = "KB" + m[1]
	} else if m := titleKBRe.FindStringSubmatch(strings.ReplaceAll(f.FileName, "-", " ")); m != nil {
		kb = "KB" + m[1]
	}
	if kb == "" {
		kb = "mu-" + strings.SplitN(updateID, "-", 2)[0]
	}
	s.Name = kb
	if m := archRe.FindStringSubmatch("-" + f.FileName + "-"); m != nil {
		arch := strings.ToLower(m[1])
		if arch == "amd64" {
			arch = "x64"
		}
		s.Name += "-" + arch
	}
	switch {
	case titleVerRe.MatchString(title):
		s.Version = titleVerRe.FindStringSubmatch(title)[1]
	case titleDateRe.MatchString(title):
		m := titleDateRe.FindStringSubmatch(title)
		s.Version = m[1] + "." + m[2]
	default:
		s.Version = now.UTC().Format("2006.01.02")
	}
	switch strings.ToLower(path.Ext(f.FileName)) {
	case ".msu":
		s.InstallCommand = msuInstall
	case ".cab":
		s.InstallCommand = cabInstall
	case ".msi":
		s.InstallCommand = msiInstall
	case ".exe":
		if kb == "KB890830" {
			s.InstallCommand = mrtInstall
		} else {
			s.InstallCommand = exeInstall
		}
	default:
		// No safe guess: the admin must supply one before importing.
		s.InstallCommand = ""
	}
	s.Notes = title + " (Microsoft Update Catalog, update " + updateID + ")"
	return s
}

// Importer runs catalog imports in the background.
type Importer struct {
	Store     *Store
	Catalog   *mucatalog.Client
	Artifacts *artifacts.Store
	Storage   artifacts.Storage
	Log       *slog.Logger
	// Now is for tests; defaults to time.Now.
	Now func() time.Time

	mu      sync.Mutex
	wg      sync.WaitGroup
	cancels map[int64]context.CancelFunc
}

// ErrBadRequest wraps errors caused by the request (shown to the user).
var ErrBadRequest = errors.New("bad request")

func (im *Importer) now() time.Time {
	if im.Now != nil {
		return im.Now()
	}
	return time.Now()
}

// Start validates req, records the import and starts the download in the
// background. The returned Import is "queued"; poll Get for progress.
func (im *Importer) Start(ctx context.Context, req ImportRequest, user string) (Import, error) {
	if !mucatalog.ValidID(req.UpdateID) {
		return Import{}, fmt.Errorf("%w: update_id must be a catalog update GUID", ErrBadRequest)
	}
	details, err := im.Catalog.Files(ctx, req.UpdateID)
	if err != nil {
		return Import{}, err
	}
	var file *mucatalog.File
	for i := range details.Files {
		f := &details.Files[i]
		if req.FileURL == "" && len(details.Files) == 1 || req.FileURL == f.URL {
			file = f
		}
	}
	if file == nil {
		names := make([]string, 0, len(details.Files))
		for _, f := range details.Files {
			names = append(names, f.FileName)
		}
		return Import{}, fmt.Errorf("%w: this update has %d files (%s); pick one with file_url",
			ErrBadRequest, len(details.Files), strings.Join(names, ", "))
	}
	sug := Suggest(details.ID, details.Title, *file, im.now())
	pick := func(v, def string) string {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
		return def
	}
	art := model.Artifact{
		Name: pick(req.Name, sug.Name), Version: pick(req.Version, sug.Version),
		OSFamily: "windows", InstallCommand: pick(req.InstallCommand, sug.InstallCommand),
		Notes: pick(req.Notes, sug.Notes),
	}
	if err := artifacts.Validate(art); err != nil {
		return Import{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	if dup, err := im.Artifacts.Exists(ctx, art.Name, art.Version); err != nil {
		return Import{}, err
	} else if dup {
		return Import{}, fmt.Errorf("%w: %s version %s already exists", store.ErrConflict, art.Name, art.Version)
	}

	var id int64
	err = im.Store.DB.QueryRow(ctx, `INSERT INTO mu_catalog_imports
		(update_id, title, file_name, url, artifact_name, artifact_version, install_command, notes, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		details.ID, details.Title, file.FileName, file.URL, art.Name, art.Version, art.InstallCommand, art.Notes, user).Scan(&id)
	if err != nil {
		return Import{}, err
	}
	art.UploadedBy = user
	art.FileName = artifacts.SafeFileName(file.FileName)

	// The download outlives the HTTP request, so it gets its own context;
	// Close cancels it on shutdown.
	dctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	im.mu.Lock()
	if im.cancels == nil {
		im.cancels = map[int64]context.CancelFunc{}
	}
	im.cancels[id] = cancel
	im.mu.Unlock()
	im.wg.Add(1)
	go func() {
		defer im.wg.Done()
		defer func() {
			im.mu.Lock()
			delete(im.cancels, id)
			im.mu.Unlock()
			cancel()
		}()
		im.run(dctx, id, *file, art)
	}()
	return im.Get(ctx, id)
}

// run downloads, verifies and stores one file, then creates the artifact.
func (im *Importer) run(ctx context.Context, id int64, f mucatalog.File, art model.Artifact) {
	log := im.Log
	if log == nil {
		log = slog.Default()
	}
	bg := context.WithoutCancel(ctx)
	_, _ = im.Store.DB.Exec(bg, `UPDATE mu_catalog_imports SET status = 'downloading', updated_at = now() WHERE id = $1`, id)

	key := artifacts.NewKey()
	pr, pw := io.Pipe()
	type dl struct {
		n   int64
		sum string
		err error
	}
	done := make(chan dl, 1)
	go func() {
		n, sum, err := im.Catalog.Download(ctx, f, pw, func(d, total int64) {
			_, _ = im.Store.DB.Exec(bg, `UPDATE mu_catalog_imports SET bytes_done = $2, bytes_total = $3, updated_at = now() WHERE id = $1`,
				id, d, max(total, 0))
		})
		pw.CloseWithError(err) // nil err closes cleanly
		done <- dl{n, sum, err}
	}()
	saved, serr := im.Storage.Save(ctx, key, pr)
	_ = pr.CloseWithError(serr)
	res := <-done

	fail := func(err error) {
		_ = im.Storage.Delete(bg, key)
		log.Warn("catalog import failed", "import", id, "err", err)
		_, _ = im.Store.DB.Exec(bg, `UPDATE mu_catalog_imports SET status = 'failed', error = $2,
			finished_at = now(), updated_at = now() WHERE id = $1`, id, err.Error())
	}
	switch {
	case res.err != nil:
		fail(res.err)
		return
	case serr != nil:
		fail(fmt.Errorf("store file: %w", serr))
		return
	case saved != res.n:
		fail(fmt.Errorf("stored %d bytes, downloaded %d", saved, res.n))
		return
	}
	art.SHA256, art.Size = res.sum, res.n
	created, err := im.Artifacts.Create(bg, art, key)
	if err != nil {
		fail(fmt.Errorf("create artifact: %w", err))
		return
	}
	log.Info("catalog import done", "import", id, "artifact", created.ID, "name", created.Name, "version", created.Version)
	_, _ = im.Store.DB.Exec(bg, `UPDATE mu_catalog_imports SET status = 'succeeded', artifact_id = $2,
		bytes_done = $3, bytes_total = $3, finished_at = now(), updated_at = now() WHERE id = $1`, id, created.ID, res.n)
}

// Close cancels running downloads and waits for them to record their
// outcome.
func (im *Importer) Close() {
	im.mu.Lock()
	for _, c := range im.cancels {
		c()
	}
	im.mu.Unlock()
	im.wg.Wait()
}

// Wait blocks until every running import has finished (tests).
func (im *Importer) Wait() { im.wg.Wait() }

const importCols = `id, update_id, title, file_name, url, status, bytes_done, bytes_total,
	artifact_name, artifact_version, install_command, notes, artifact_id, error, requested_by, created_at, finished_at`

func scanImport(r pgx.Row) (Import, error) {
	var i Import
	err := r.Scan(&i.ID, &i.UpdateID, &i.Title, &i.FileName, &i.URL, &i.Status, &i.BytesDone, &i.BytesTotal,
		&i.ArtifactName, &i.ArtifactVersion, &i.InstallCommand, &i.Notes, &i.ArtifactID, &i.Error,
		&i.RequestedBy, &i.CreatedAt, &i.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, store.ErrNotFound
	}
	return i, err
}

// staleAfter: an import whose row has not moved for this long belongs to
// a process that died (progress is written about once a second).
const staleAfter = 10 * time.Minute

// expireStale marks imports abandoned by a crashed or restarted process as
// failed. It runs before every read, which is cheap (an indexed handful of
// rows) and works with several replicas: a live download keeps touching
// updated_at, so only dead ones match.
func (im *Importer) expireStale(ctx context.Context) {
	_, _ = im.Store.DB.Exec(ctx, `UPDATE mu_catalog_imports SET status = 'failed',
		error = 'interrupted: the server restarted during the download', finished_at = now()
		WHERE status IN ('queued', 'downloading') AND updated_at < now() - make_interval(secs => $1)`,
		staleAfter.Seconds())
}

// Get returns one import.
func (im *Importer) Get(ctx context.Context, id int64) (Import, error) {
	im.expireStale(ctx)
	return scanImport(im.Store.DB.QueryRow(ctx, `SELECT `+importCols+` FROM mu_catalog_imports WHERE id = $1`, id))
}

// List returns the most recent imports, newest first.
func (im *Importer) List(ctx context.Context, limit int) ([]Import, error) {
	im.expireStale(ctx)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := im.Store.DB.Query(ctx, `SELECT `+importCols+` FROM mu_catalog_imports ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Import, error) { return scanImport(r) })
}
