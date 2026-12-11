package artifacts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/catalog"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// DefaultMaxUpload is the default upload size limit (2 GiB): big enough for
// most installers, small enough that one mistake cannot fill the disk.
const DefaultMaxUpload int64 = 2 << 30

// API serves the artifact endpoints.
type API struct {
	Store   *Store
	Storage Storage
	// MaxUploadBytes limits the file part of an upload (0 = DefaultMaxUpload).
	MaxUploadBytes int64
	// ServerLookup loads a server for per-server RBAC; must return
	// store.ErrNotFound for unknown ids.
	ServerLookup func(ctx context.Context, id int64) (model.Server, error)
	// Enqueue creates and queues a job.
	Enqueue func(ctx context.Context, j model.Job) (model.Job, error)
	// Audit is optional.
	Audit func(ctx context.Context, e model.AuditEntry) error
}

// Routes registers the artifact endpoints under /api/v1.
//
// Roles: listing is viewer; downloading the bytes is operator (installers
// are often licensed software); upload and delete are admin because an
// artifact's install command runs as root/SYSTEM on servers.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	mux.Handle("GET /api/v1/artifacts", auth.RequireAny(model.RoleViewer, h(a.list)))
	mux.Handle("POST /api/v1/artifacts", auth.Require(model.RoleAdmin, h(a.upload)))
	mux.Handle("GET /api/v1/artifacts/{id}", auth.RequireAny(model.RoleViewer, h(a.get)))
	mux.Handle("DELETE /api/v1/artifacts/{id}", auth.Require(model.RoleAdmin, h(a.delete)))
	mux.Handle("GET /api/v1/artifacts/{id}/download", auth.RequireAny(model.RoleOperator, h(a.download)))
	mux.Handle("GET /api/v1/servers/{id}/artifacts", auth.RequireAny(model.RoleViewer, h(a.serverDeployments)))
	mux.Handle("POST /api/v1/servers/{id}/deploy-artifact", auth.RequireAny(model.RoleOperator, h(a.deploy)))
}

// Group is one logical artifact name with all its uploaded versions,
// newest version first (by version number, not upload time).
type Group struct {
	Name     string           `json:"name"`
	Latest   string           `json:"latest"`
	Versions []model.Artifact `json:"versions"`
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	all, err := a.Store.List(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": GroupByName(all)})
}

// GroupByName groups artifacts by name, sorting versions newest first.
func GroupByName(all []model.Artifact) []Group {
	groups := []Group{}
	idx := map[string]int{}
	for _, art := range all {
		i, ok := idx[art.Name]
		if !ok {
			i = len(groups)
			idx[art.Name] = i
			groups = append(groups, Group{Name: art.Name})
		}
		groups[i].Versions = append(groups[i].Versions, art)
	}
	for i := range groups {
		v := groups[i].Versions
		sort.SliceStable(v, func(x, y int) bool { return catalog.CompareVersions(v[x].Version, v[y].Version) > 0 })
		groups[i].Latest = v[0].Version
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	art, _, err := a.Store.Get(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, art)
}

var (
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
)

// upload streams a multipart upload to storage while computing SHA-256, so
// a 2 GB installer never sits in memory. Fields: file, name, version,
// os_family, install_command, notes. Sending the text fields before the
// file lets us reject a duplicate name+version without reading the file.
func (a *API) upload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	limit := a.MaxUploadBytes
	if limit <= 0 {
		limit = DefaultMaxUpload
	}
	// Hard cap on the whole body: file limit + room for the text fields.
	r.Body = http.MaxBytesReader(w, r.Body, limit+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "expected multipart/form-data")
		return
	}
	fields := map[string]string{}
	var art model.Artifact
	var key string
	stored := false
	// If anything below fails after the file was stored, delete it again.
	defer func() {
		if key != "" && stored {
			_ = a.Storage.Delete(context.WithoutCancel(ctx), key)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			uploadError(w, err)
			return
		}
		if part.FormName() != "file" {
			b, err := io.ReadAll(io.LimitReader(part, 64<<10))
			if err != nil {
				uploadError(w, err)
				return
			}
			fields[part.FormName()] = strings.TrimSpace(string(b))
			continue
		}
		if stored {
			auth.WriteError(w, http.StatusBadRequest, "bad_request", "only one file per upload")
			return
		}
		if n, v := fields["name"], fields["version"]; n != "" && v != "" {
			if dup, err := a.Store.Exists(ctx, n, v); err != nil {
				internalError(w, err)
				return
			} else if dup {
				auth.WriteError(w, http.StatusConflict, "conflict", fmt.Sprintf("%s version %s already exists", n, v))
				return
			}
		}
		art.FileName = SafeFileName(part.FileName())
		h := sha256.New()
		lr := &limitReader{r: part, left: limit}
		key = NewKey()
		n, err := a.Storage.Save(ctx, key, io.TeeReader(lr, h))
		stored = err == nil
		if lr.exceeded {
			auth.WriteError(w, http.StatusRequestEntityTooLarge, "bad_request",
				fmt.Sprintf("file exceeds the %d byte upload limit", limit))
			return
		}
		if err != nil {
			uploadError(w, err)
			return
		}
		art.Size = n
		art.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	if !stored {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "missing file part")
		return
	}
	art.Name, art.Version = fields["name"], fields["version"]
	art.OSFamily, art.InstallCommand, art.Notes = fields["os_family"], fields["install_command"], fields["notes"]
	if err := validate(art); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	p, _ := auth.FromContext(ctx)
	art.UploadedBy = p.Username
	out, err := a.Store.Create(ctx, art, key)
	if errors.Is(err, store.ErrConflict) {
		auth.WriteError(w, http.StatusConflict, "conflict", fmt.Sprintf("%s version %s already exists", art.Name, art.Version))
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	stored = false // keep the file: it is referenced now
	a.audit(r, "artifact.upload", out.ID, out)
	writeJSON(w, http.StatusCreated, out)
}

// Validate checks an artifact's user-supplied fields (name, version, OS
// family, install command) the same way an upload does. Other ways of
// creating artifacts (the Microsoft Update Catalog import) use it too.
func Validate(a model.Artifact) error { return validate(a) }

func validate(a model.Artifact) error {
	var errs []string
	if !nameRe.MatchString(a.Name) {
		errs = append(errs, "name must be letters, digits, '.', '_' or '-' (max 100)")
	}
	if !versionRe.MatchString(a.Version) {
		errs = append(errs, "version is required (letters, digits, '.', '_', '+', '~', '-'; max 64)")
	}
	if a.OSFamily != "linux" && a.OSFamily != "windows" {
		errs = append(errs, "os_family must be linux or windows")
	}
	if !strings.Contains(a.InstallCommand, "{file}") {
		errs = append(errs, "install_command must contain {file}")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// limitReader is io.LimitReader that remembers whether the limit was hit,
// so we can answer 413 instead of silently truncating the installer.
type limitReader struct {
	r        io.Reader
	left     int64
	exceeded bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// Probe one byte: if there is more data, the file is too big.
		var b [1]byte
		if n, _ := l.r.Read(b[:]); n > 0 {
			l.exceeded = true
			return 0, errors.New("upload too large")
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

func uploadError(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		auth.WriteError(w, http.StatusRequestEntityTooLarge, "bad_request", "upload too large")
		return
	}
	auth.WriteError(w, http.StatusBadRequest, "bad_request", "upload failed: "+err.Error())
}

func (a *API) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	key, err := a.Store.Delete(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if err := a.Storage.Delete(r.Context(), key); err != nil {
		// Metadata is gone; an orphaned file only wastes disk. Log it.
		slog.Error("artifact file delete failed", "key", key, "err", err)
	}
	a.audit(r, "artifact.delete", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) download(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	art, key, err := a.Store.Get(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	f, err := a.Storage.Open(r.Context(), key)
	if err != nil {
		internalError(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": art.FileName}))
	w.Header().Set("X-Checksum-SHA256", art.SHA256)
	// ServeContent handles Range requests, so big downloads can resume.
	http.ServeContent(w, r, art.FileName, art.CreatedAt, f)
}

func (a *API) serverDeployments(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleViewer)
	if !ok {
		return
	}
	ds, err := a.Store.ListDeployments(r.Context(), srv.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ds})
}

func (a *API) deploy(w http.ResponseWriter, r *http.Request) {
	srv, ok := a.serverFor(w, r, model.RoleOperator)
	if !ok {
		return
	}
	var in struct {
		ArtifactID int64 `json:"artifact_id"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.ArtifactID <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", `body must be {"artifact_id": <id>}`)
		return
	}
	art, _, err := a.Store.Get(r.Context(), in.ArtifactID)
	if errors.Is(err, store.ErrNotFound) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "artifact not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	if srv.OSFamily != "" && srv.OSFamily != art.OSFamily {
		auth.WriteError(w, http.StatusBadRequest, "bad_request",
			fmt.Sprintf("artifact is for %s but server is %s", art.OSFamily, srv.OSFamily))
		return
	}
	params, _ := json.Marshal(DeployParams{ArtifactID: art.ID, Name: art.Name, Version: art.Version})
	p, _ := auth.FromContext(r.Context())
	job, err := a.Enqueue(r.Context(), model.Job{Kind: model.JobDeployArtifact, ServerID: srv.ID,
		Status: model.JobQueued, Params: params, RequestedBy: p.Username})
	if errors.Is(err, store.ErrConflict) {
		auth.WriteError(w, http.StatusConflict, "conflict", "server already has an active mutating job")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

// serverFor loads {id} and checks role on that server. Servers outside the
// caller's scope answer 404, like unknown ones.
func (a *API) serverFor(w http.ResponseWriter, r *http.Request, role model.Role) (model.Server, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return model.Server{}, false
	}
	srv, err := a.ServerLookup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return srv, false
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanOnServer(model.RoleViewer, srv.GroupIDs) {
		auth.WriteError(w, http.StatusNotFound, "not_found", "server not found")
		return srv, false
	}
	if !p.CanOnServer(role, srv.GroupIDs) {
		auth.WriteError(w, http.StatusForbidden, "forbidden", "requires role "+string(role)+" on this server")
		return srv, false
	}
	return srv, true
}

func (a *API) audit(r *http.Request, action string, id int64, details any) {
	if a.Audit == nil {
		return
	}
	p, _ := auth.FromContext(r.Context())
	b, _ := json.Marshal(details)
	if err := a.Audit(r.Context(), model.AuditEntry{Actor: p.Username, Action: action,
		Target: "artifact:" + strconv.FormatInt(id, 10), Details: b}); err != nil {
		slog.Error("audit failed", "action", action, "err", err)
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		internalError(w, err)
	}
}

func internalError(w http.ResponseWriter, err error) {
	slog.Error("artifacts api", "err", err)
	auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
}
