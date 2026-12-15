package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// DeploymentSource reports what a finished deployment installed.
type DeploymentSource interface {
	InstalledByDeployment(ctx context.Context, deploymentID int64) ([]model.Update, error)
}

// API serves the baseline endpoints under /api/v1.
type API struct {
	Svc         *Service
	Cache       *Cache           // nil: no patch cache
	Deployments DeploymentSource // nil: "from a deployment" is unavailable
	Audit       func(ctx context.Context, e model.AuditEntry) error
}

// Routes registers the endpoints. Session and CSRF middleware wrap the mux.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.Handler { return f }
	view := func(f http.HandlerFunc) http.Handler { return auth.RequireAny(model.RoleViewer, h(f)) }
	admin := func(f http.HandlerFunc) http.Handler { return auth.Require(model.RoleAdmin, h(f)) }
	const p = "/api/v1"
	mux.Handle("GET "+p+"/baselines", view(a.list))
	mux.Handle("POST "+p+"/baselines", admin(a.create))
	mux.Handle("POST "+p+"/baselines/from-deployment", admin(a.fromDeployment))
	mux.Handle("POST "+p+"/baselines/draft", admin(a.draft))
	mux.Handle("GET "+p+"/baselines/alerts", view(a.alerts))
	mux.Handle("GET "+p+"/baselines/levels", view(a.levels))
	mux.Handle("GET "+p+"/baselines/{id}/levels", view(a.levels))
	mux.Handle("GET "+p+"/baselines/{id}/sources", view(a.sources))
	mux.Handle("DELETE "+p+"/baselines/{id}/sources/{server}", admin(a.removeSource))
	mux.Handle("GET "+p+"/baselines/{id}", view(a.get))
	mux.Handle("GET "+p+"/baselines/{id}/alerts", view(a.alerts))
	mux.Handle("PATCH "+p+"/baselines/{id}", admin(a.patch))
	mux.Handle("DELETE "+p+"/baselines/{id}", admin(a.remove))
	mux.Handle("GET "+p+"/baselines/{id}/revisions", view(a.revisions))
	mux.Handle("POST "+p+"/baselines/{id}/revisions", admin(a.addRevision))
	mux.Handle("GET "+p+"/baselines/{id}/revisions/{rev}", view(a.revision))
	mux.Handle("POST "+p+"/baselines/{id}/revisions/{rev}/approve", admin(a.approveRevision))
	mux.Handle("DELETE "+p+"/baselines/{id}/revisions/{rev}", admin(a.rejectRevision))
	mux.Handle("GET "+p+"/baselines/{id}/assignments", view(a.assignments))
	mux.Handle("PUT "+p+"/baselines/{id}/assignments", admin(a.putAssignment))
	mux.Handle("DELETE "+p+"/baseline-assignments/{id}", admin(a.deleteAssignment))
	mux.Handle("GET "+p+"/servers/{id}/baselines", view(a.serverBaselines))
	mux.Handle("GET "+p+"/groups/{id}/baselines", view(a.groupBaselines))
	mux.Handle("GET "+p+"/servers/{id}/holds", view(a.serverHolds))
	mux.Handle("POST "+p+"/servers/{id}/holds", admin(a.addServerHold))
	mux.Handle("GET "+p+"/groups/{id}/holds", view(a.groupHolds))
	mux.Handle("POST "+p+"/groups/{id}/holds", admin(a.addGroupHold))
	mux.Handle("DELETE "+p+"/holds/{id}", admin(a.deleteHold))
	mux.Handle("GET "+p+"/deployments/{id}/baselines", view(a.deploymentRuns))
	mux.Handle("POST "+p+"/baselines/{id}/stage", admin(a.stage))
	mux.Handle("GET "+p+"/servers/{id}/native-locks", view(a.nativeLocks))
	mux.Handle("POST "+p+"/servers/{id}/native-locks/sync", admin(a.nativeSync))
	mux.Handle("GET "+p+"/baselines/{id}/staging", view(a.staging))
	mux.Handle("GET "+p+"/patch-cache", view(a.cacheStats))
	mux.Handle("POST "+p+"/patch-cache/gc", admin(a.cacheGC))
}

type createReq struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        Kind   `json:"kind"`
	OSFamily    string `json:"os_family"`
	OSRelease   string `json:"os_release"`
	// NativeEnforce also sets a do-not-install baseline in the hosts' package managers.
	NativeEnforce bool    `json:"native_enforce"`
	CacheMode     string  `json:"cache_mode"`
	Entries       []Entry `json:"entries"`
	// A tracking baseline takes its sources here, once, and no entries.
	// Groups are expanded to their members now.
	SourceServerIDs []int64 `json:"source_server_ids"`
	SourceGroupIDs  []int64 `json:"source_group_ids"`
	RequireApproval bool    `json:"require_approval"`
}

func checkMeta(name string, kind Kind, osFamily string) error {
	if err := validName(name); err != nil {
		return err
	}
	if !kind.Valid() {
		return errors.New("kind must be standard, minimum, deny or tracking")
	}
	if osFamily != "" && osFamily != "linux" && osFamily != "windows" {
		return errors.New("os_family must be empty, linux or windows")
	}
	return nil
}

func (a *API) alerts(w http.ResponseWriter, r *http.Request) {
	var id int64
	if r.PathValue("id") != "" {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	as, err := a.Svc.Alerts(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if as == nil {
		as = []Alert{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": as})
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	bs, err := a.Svc.Store.ListBaselines(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": bs})
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	in := createReq{Kind: KindStandard}
	if !decode(w, r, &in) {
		return
	}
	if err := checkMeta(in.Name, in.Kind, in.OSFamily); err != nil {
		badReq(w, err)
		return
	}
	if in.CacheMode != "" && in.CacheMode != "repo_first" && in.CacheMode != "cache_only" {
		badReq(w, errors.New("cache_mode must be repo_first or cache_only"))
		return
	}
	if in.Kind == KindTracking {
		if len(in.Entries) > 0 {
			badReq(w, errors.New("a tracking baseline takes its versions from its source servers, not from entries"))
			return
		}
	} else {
		if len(in.SourceServerIDs)+len(in.SourceGroupIDs) > 0 || in.RequireApproval {
			badReq(w, errors.New("source servers and require_approval belong to a tracking baseline"))
			return
		}
		if err := ValidateEntries(in.Kind, in.Entries); err != nil {
			badReq(w, err)
			return
		}
	}
	if err := ValidateOSRelease(in.OSRelease); err != nil {
		badReq(w, err)
		return
	}
	if in.NativeEnforce && in.Kind != KindDeny {
		badReq(w, errors.New("only a do-not-install baseline can be enforced natively"))
		return
	}
	nb := Baseline{Name: strings.TrimSpace(in.Name),
		Description: in.Description, Kind: in.Kind, OSFamily: in.OSFamily, OSRelease: strings.TrimSpace(in.OSRelease),
		NativeEnforce: in.NativeEnforce, CacheMode: in.CacheMode, RequireApproval: in.RequireApproval}
	var b Baseline
	var err error
	if in.Kind == KindTracking {
		b, err = a.Svc.CreateTracking(r.Context(), nb, in.SourceServerIDs, in.SourceGroupIDs, actor(r))
		if errors.Is(err, errNoLevel) {
			badReq(w, err)
			return
		}
	} else {
		b, err = a.Svc.Store.CreateBaseline(r.Context(), nb, in.Entries, actor(r))
	}
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.create", "baseline:"+strconv.FormatInt(b.ID, 10), b)
	writeJSON(w, http.StatusCreated, b)
}

type fromDeploymentReq struct {
	DeploymentID int64  `json:"deployment_id"`
	BaselineID   int64  `json:"baseline_id"` // 0 = new baseline
	Name         string `json:"name"`
	OSFamily     string `json:"os_family"`
	Note         string `json:"note"`
}

// fromDeployment saves what a deployment installed as a new baseline, or
// as the next revision of an existing one.
func (a *API) fromDeployment(w http.ResponseWriter, r *http.Request) {
	var in fromDeploymentReq
	if !decode(w, r, &in) {
		return
	}
	if a.Deployments == nil {
		auth.WriteError(w, http.StatusNotImplemented, "unavailable", "deployments are not available")
		return
	}
	ups, err := a.Deployments.InstalledByDeployment(r.Context(), in.DeploymentID)
	if err != nil {
		storeError(w, err)
		return
	}
	entries := EntriesFromUpdates(ups)
	if len(entries) == 0 {
		auth.WriteError(w, http.StatusConflict, "conflict", "that deployment installed nothing to save")
		return
	}
	dep := in.DeploymentID
	note := in.Note
	if note == "" {
		note = "saved from deployment " + strconv.FormatInt(dep, 10)
	}
	ctx := r.Context()
	var b Baseline
	if in.BaselineID > 0 {
		if b, err = a.Svc.Store.GetBaseline(ctx, in.BaselineID); err != nil {
			storeError(w, err)
			return
		}
		if b.Kind == KindTracking {
			auth.WriteError(w, http.StatusConflict, "conflict", errTrackingEdit.Error())
			return
		}
		if _, err = a.Svc.Store.AddRevision(ctx, b.ID, entries, note, actor(r), &dep); err != nil {
			storeError(w, err)
			return
		}
	} else {
		if err := checkMeta(in.Name, KindStandard, in.OSFamily); err != nil {
			badReq(w, err)
			return
		}
		if b, err = a.Svc.Store.CreateBaseline(ctx, Baseline{Name: strings.TrimSpace(in.Name), Kind: KindStandard, OSFamily: in.OSFamily}, entries, actor(r)); err != nil {
			storeError(w, err)
			return
		}
		// Record where revision 1 came from.
		_, _ = a.Svc.Store.DB.Exec(ctx, `UPDATE baseline_revisions SET source_deployment_id = $2, note = $3 WHERE baseline_id = $1 AND rev = 1`, b.ID, dep, note)
	}
	b, _ = a.Svc.Store.GetBaseline(ctx, b.ID)
	a.audit(r, "baseline.from_deployment", "baseline:"+strconv.FormatInt(b.ID, 10), in)
	a.autoStage(r, b.ID)
	writeJSON(w, http.StatusCreated, b)
}

// EntriesFromUpdates turns installed updates into standard entries. When
// the same package was installed at several versions (different servers),
// the highest wins.
func EntriesFromUpdates(ups []model.Update) []Entry {
	best := map[string]Entry{}
	for _, u := range ups {
		name := u.Name
		if u.KB != "" {
			name = u.KB
		}
		if name == "" || u.NewVersion == "" && u.KB == "" {
			continue
		}
		v := u.NewVersion
		if v == "" {
			v = u.KB
		}
		k := strings.ToLower(name) + "/" + u.Arch
		if cur, ok := best[k]; !ok || store.CompareVersions(v, cur.Version) > 0 {
			best[k] = Entry{Name: name, Arch: u.Arch, Version: v}
		}
	}
	out := make([]Entry, 0, len(best))
	for _, e := range best {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name || out[i].Name == out[j].Name && out[i].Arch < out[j].Arch
	})
	return out
}

func (a *API) load(w http.ResponseWriter, r *http.Request) (Baseline, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return Baseline{}, false
	}
	b, err := a.Svc.Store.GetBaseline(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return Baseline{}, false
	}
	return b, true
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	if b, ok := a.load(w, r); ok {
		writeJSON(w, http.StatusOK, b)
	}
}

type patchReq struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	CacheMode   *string `json:"cache_mode"`
	// AutoPublish sets where new revisions come from (null source group
	// turns it off) and whether they wait for approval.
	OSRelease     *string `json:"os_release"`
	NativeEnforce *bool   `json:"native_enforce"`
	AutoPublish   *struct {
		SourceGroupID   *int64 `json:"source_group_id"`
		RequireApproval bool   `json:"require_approval"`
	} `json:"auto_publish"`
	// RequireApproval switches the approval gate of a tracking baseline.
	RequireApproval *bool `json:"require_approval"`
}

func (a *API) patch(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	var in patchReq
	if !decode(w, r, &in) {
		return
	}
	if b.Kind == KindTracking && in.AutoPublish != nil {
		badReq(w, errors.New("a tracking baseline publishes from the source servers chosen when it was created"))
		return
	}
	if b.Kind != KindTracking && in.RequireApproval != nil {
		badReq(w, errors.New("require_approval belongs to a tracking baseline; use auto_publish"))
		return
	}
	if in.Name != nil {
		b.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		b.Description = *in.Description
	}
	if in.CacheMode != nil {
		b.CacheMode = *in.CacheMode
	}
	if b.CacheMode != "repo_first" && b.CacheMode != "cache_only" {
		badReq(w, errors.New("cache_mode must be repo_first or cache_only"))
		return
	}
	if err := validName(b.Name); err != nil {
		badReq(w, err)
		return
	}
	out, err := a.Svc.Store.UpdateBaseline(r.Context(), b.ID, b.Name, b.Description, b.CacheMode)
	if err != nil {
		storeError(w, err)
		return
	}
	if in.OSRelease != nil || in.NativeEnforce != nil {
		rel, nat := b.OSRelease, b.NativeEnforce
		if in.OSRelease != nil {
			rel = strings.TrimSpace(*in.OSRelease)
		}
		if in.NativeEnforce != nil {
			nat = *in.NativeEnforce
		}
		if err := ValidateOSRelease(rel); err != nil {
			badReq(w, err)
			return
		}
		if nat && b.Kind != KindDeny {
			badReq(w, errors.New("only a do-not-install baseline can be enforced natively"))
			return
		}
		if out, err = a.Svc.Store.SetScope(r.Context(), b.ID, rel, nat); err != nil {
			storeError(w, err)
			return
		}
		a.syncNative(r, a.Svc.ServersOfBaseline(r.Context(), b.ID))
	}
	if in.AutoPublish != nil {
		ap := in.AutoPublish
		if ap.SourceGroupID != nil {
			if b.Kind != KindStandard {
				badReq(w, errors.New("only standard baselines can publish from a deployment"))
				return
			}
			if _, err := a.Svc.Servers.GetGroup(r.Context(), *ap.SourceGroupID); err != nil {
				badReq(w, errors.New("that source group does not exist"))
				return
			}
		}
		if out, err = a.Svc.Store.SetPublishing(r.Context(), b.ID, ap.SourceGroupID, ap.RequireApproval && ap.SourceGroupID != nil); err != nil {
			storeError(w, err)
			return
		}
	}
	if in.RequireApproval != nil {
		if out, err = a.Svc.Store.SetPublishing(r.Context(), b.ID, nil, *in.RequireApproval); err != nil {
			storeError(w, err)
			return
		}
	}
	a.audit(r, "baseline.update", "baseline:"+strconv.FormatInt(b.ID, 10), in)
	writeJSON(w, http.StatusOK, out)
}

func (a *API) remove(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	if err := a.Svc.Store.DeleteBaseline(r.Context(), b.ID); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.delete", "baseline:"+strconv.FormatInt(b.ID, 10), b)
	if a.Cache != nil {
		if _, _, err := a.Cache.GC(r.Context()); err != nil {
			slog.Warn("patch cache cleanup", "err", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) revisions(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	rs, err := a.Svc.Store.ListRevisions(r.Context(), b.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rs})
}

func (a *API) revision(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	n, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil || n < 1 {
		badReq(w, errors.New("invalid revision"))
		return
	}
	rev, err := a.Svc.Store.GetRevision(r.Context(), b.ID, n)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

type revisionReq struct {
	Entries []Entry `json:"entries"`
	Note    string  `json:"note"`
}

func (a *API) addRevision(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	var in revisionReq
	if !decode(w, r, &in) {
		return
	}
	if b.Kind == KindTracking {
		auth.WriteError(w, http.StatusConflict, "conflict", errTrackingEdit.Error())
		return
	}
	if err := ValidateEntries(b.Kind, in.Entries); err != nil {
		badReq(w, err)
		return
	}
	rev, err := a.Svc.Store.AddRevision(r.Context(), b.ID, in.Entries, in.Note, actor(r), nil)
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.revision", "baseline:"+strconv.FormatInt(b.ID, 10), map[string]any{"rev": rev.Rev, "entries": len(rev.Entries)})
	a.autoStage(r, b.ID)
	if b.Kind == KindDeny && b.NativeEnforce {
		a.syncNative(r, a.Svc.ServersOfBaseline(r.Context(), b.ID))
	}
	writeJSON(w, http.StatusCreated, rev)
}

func (a *API) assignments(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	as, err := a.Svc.Store.ListAssignments(r.Context(), b.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": as})
}

type assignReq struct {
	GroupID   *int64 `json:"group_id"`
	ServerID  *int64 `json:"server_id"`
	PinnedRev *int   `json:"pinned_rev"`
}

func (a *API) putAssignment(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	var in assignReq
	if !decode(w, r, &in) {
		return
	}
	if (in.GroupID == nil) == (in.ServerID == nil) {
		badReq(w, errors.New("give exactly one of group_id and server_id"))
		return
	}
	if in.PinnedRev != nil {
		if pr, err := a.Svc.Store.GetRevision(r.Context(), b.ID, *in.PinnedRev); err != nil || !pr.Approved {
			badReq(w, errors.New("pin an approved revision of this baseline"))
			return
		}
	}
	out, err := a.Svc.Store.PutAssignment(r.Context(), Assignment{BaselineID: b.ID, GroupID: in.GroupID, ServerID: in.ServerID, PinnedRev: in.PinnedRev})
	if err == nil && b.Kind == KindDeny && b.NativeEnforce {
		a.syncNative(r, a.Svc.ServersOfBaseline(r.Context(), b.ID))
	}
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.assign", "baseline:"+strconv.FormatInt(b.ID, 10), in)
	warns := a.Svc.AssignWarnings(r.Context(), b, in.GroupID, in.ServerID)
	if warns == nil {
		warns = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Assignment
		Warnings []string `json:"warnings"`
	}{out, warns})
}

func (a *API) deleteAssignment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	asg, _ := a.Svc.Store.GetAssignment(r.Context(), id)
	if err := a.Svc.Store.DeleteAssignment(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	if asg.ServerID != nil {
		a.syncNative(r, []int64{*asg.ServerID})
	} else if asg.GroupID != nil {
		a.syncNative(r, a.Svc.ServersOfHold(r.Context(), Hold{GroupID: asg.GroupID}))
	}
	a.audit(r, "baseline.unassign", "assignment:"+strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

// assignmentView adds the baseline's name to an assignment, for the
// server and group settings pages.
type assignmentView struct {
	Assignment
	BaselineName string `json:"baseline_name"`
	LatestRev    int    `json:"latest_rev"`
}

func (a *API) viewAssignments(ctx context.Context, as []Assignment) ([]assignmentView, error) {
	out := make([]assignmentView, 0, len(as))
	for _, x := range as {
		b, err := a.Svc.Store.GetBaseline(ctx, x.BaselineID)
		if err != nil {
			return nil, err
		}
		out = append(out, assignmentView{Assignment: x, BaselineName: b.Name, LatestRev: b.LatestRev})
	}
	return out, nil
}

func (a *API) serverBaselines(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	own, err := a.Svc.Store.ListTargetAssignments(ctx, nil, &id)
	if err != nil {
		storeError(w, err)
		return
	}
	eff, err := a.Svc.Effective(ctx, id)
	if err != nil {
		storeError(w, err)
		return
	}
	v, err := a.viewAssignments(ctx, own)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignments": v, "effective": eff})
}

func (a *API) groupBaselines(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	as, err := a.Svc.Store.ListTargetAssignments(r.Context(), &id, nil)
	if err != nil {
		storeError(w, err)
		return
	}
	v, err := a.viewAssignments(r.Context(), as)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignments": v})
}

type holdReq struct {
	Name        string `json:"name"`
	VersionGlob string `json:"version_glob"`
	Reason      string `json:"reason"`
	// Native also sets the host's own lock for the installed version.
	Native bool `json:"native"`
}

func (a *API) listHolds(w http.ResponseWriter, r *http.Request, group bool) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var hs []Hold
	var err error
	if group {
		hs, err = a.Svc.Store.ListHolds(r.Context(), &id, nil)
	} else {
		hs, err = a.Svc.Store.ListHolds(r.Context(), nil, &id)
	}
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": hs})
}

func (a *API) serverHolds(w http.ResponseWriter, r *http.Request) { a.listHolds(w, r, false) }
func (a *API) groupHolds(w http.ResponseWriter, r *http.Request)  { a.listHolds(w, r, true) }

func (a *API) addHold(w http.ResponseWriter, r *http.Request, group bool) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in holdReq
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		badReq(w, errors.New("name is required"))
		return
	}
	h := Hold{Name: in.Name, VersionGlob: strings.TrimSpace(in.VersionGlob), Reason: in.Reason, Native: in.Native, CreatedBy: actor(r)}
	if group {
		h.GroupID = &id
	} else {
		h.ServerID = &id
	}
	out, err := a.Svc.Store.CreateHold(r.Context(), h)
	if err != nil {
		storeError(w, err)
		return
	}
	if out.Native {
		a.syncNative(r, a.Svc.ServersOfHold(r.Context(), out))
	}
	a.audit(r, "baseline.hold.create", "hold:"+strconv.FormatInt(out.ID, 10), out)
	writeJSON(w, http.StatusCreated, out)
}

func (a *API) addServerHold(w http.ResponseWriter, r *http.Request) { a.addHold(w, r, false) }
func (a *API) addGroupHold(w http.ResponseWriter, r *http.Request)  { a.addHold(w, r, true) }

func (a *API) deleteHold(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	hold, _ := a.Svc.Store.GetHold(r.Context(), id)
	if err := a.Svc.Store.DeleteHold(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	if hold.Native {
		a.syncNative(r, a.Svc.ServersOfHold(r.Context(), hold))
	}
	a.audit(r, "baseline.hold.delete", "hold:"+strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deploymentRuns(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rs, err := a.Svc.Store.ListRuns(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rs})
}

// --- helpers ---

func actor(r *http.Request) string {
	p, _ := auth.FromContext(r.Context())
	return p.Username
}

func (a *API) audit(r *http.Request, action, target string, details any) {
	if a.Audit == nil {
		return
	}
	b, _ := json.Marshal(details)
	if err := a.Audit(r.Context(), model.AuditEntry{Actor: actor(r), Action: action, Target: target, Details: b}); err != nil {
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

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func badReq(w http.ResponseWriter, err error) {
	auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, store.ErrConflict):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	default:
		slog.Error("baseline api", "err", err)
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// autoStage pre-stages a newly published revision on its followers. A
// failure is logged only: publishing must not fail because a server is down.
func (a *API) autoStage(r *http.Request, baselineID int64) {
	if a.Svc.Enqueue == nil {
		return
	}
	if _, err := a.Svc.Stage(context.WithoutCancel(r.Context()), baselineID, nil, "baseline:"+actor(r)); err != nil {
		slog.Warn("baseline auto-stage", "baseline", baselineID, "err", err)
	}
}

func (a *API) stage(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	var in struct {
		ServerIDs []int64 `json:"server_ids"`
	}
	if r.ContentLength != 0 && !decode(w, r, &in) {
		return
	}
	res, err := a.Svc.Stage(r.Context(), b.ID, in.ServerIDs, "baseline:"+actor(r))
	if err != nil {
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if res.Queued == nil {
		res.Queued = []int64{}
	}
	if res.Skipped == nil {
		res.Skipped = []string{}
	}
	a.audit(r, "baseline.stage", "baseline:"+strconv.FormatInt(b.ID, 10), res)
	writeJSON(w, http.StatusAccepted, res)
}

func (a *API) staging(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	items, err := a.Svc.Store.ListStaging(r.Context(), b.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "latest_rev": b.LatestRev})
}

func (a *API) cacheStats(w http.ResponseWriter, r *http.Request) {
	if a.Cache == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	st, err := a.Cache.Stats(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "files": st.Files, "bytes": st.Bytes, "max_bytes": st.MaxBytes, "keep_revisions": a.Cache.KeepRevisions})
}

func (a *API) cacheGC(w http.ResponseWriter, r *http.Request) {
	if a.Cache == nil {
		auth.WriteError(w, http.StatusConflict, "conflict", "the patch cache is not configured")
		return
	}
	files, bytes, err := a.Cache.GC(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "patchcache.gc", "patchcache", map[string]any{"files": files, "bytes": bytes})
	writeJSON(w, http.StatusOK, map[string]any{"files": files, "bytes": bytes})
}

// levels reports, per exact-version baseline (or one), how many of its
// followers match the newest revision.
func (a *API) levels(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") != "" {
		b, ok := a.load(w, r)
		if !ok {
			return
		}
		if !b.Kind.Exact() {
			badReq(w, errors.New("only standard and tracking baselines have a level"))
			return
		}
		l, err := a.Svc.Level(r.Context(), b)
		if err != nil {
			storeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, l)
		return
	}
	ls, err := a.Svc.Levels(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ls})
}

func (a *API) sources(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	ids, err := a.Svc.Store.ListSources(r.Context(), b.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ids})
}

func (a *API) removeSource(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	sid, err := strconv.ParseInt(r.PathValue("server"), 10, 64)
	if err != nil {
		badReq(w, errors.New("invalid server id"))
		return
	}
	if err := a.Svc.Store.RemoveSource(r.Context(), b.ID, sid); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.source.remove", "baseline:"+strconv.FormatInt(b.ID, 10), map[string]any{"server_id": sid})
	w.WriteHeader(http.StatusNoContent)
}

// draft proposes entries from servers, a rule, a screening or an import.
func (a *API) draft(w http.ResponseWriter, r *http.Request) {
	var in DraftRequest
	if !decode(w, r, &in) {
		return
	}
	d, err := a.Svc.MakeDraft(r.Context(), in)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			storeError(w, err)
			return
		}
		badReq(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func revParam(w http.ResponseWriter, r *http.Request) (int, bool) {
	n, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil || n <= 0 {
		badReq(w, errors.New("invalid revision"))
		return 0, false
	}
	return n, true
}

// approveRevision lets a revision that waits for approval be used, and stages it.
func (a *API) approveRevision(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	rev, ok := revParam(w, r)
	if !ok {
		return
	}
	if err := a.Svc.Store.ApproveRevision(r.Context(), b.ID, rev, actor(r)); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.approve", "baseline:"+strconv.FormatInt(b.ID, 10), map[string]any{"rev": rev})
	a.autoStage(r, b.ID)
	out, err := a.Svc.Store.GetRevision(r.Context(), b.ID, rev)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// rejectRevision discards a revision that was never approved.
func (a *API) rejectRevision(w http.ResponseWriter, r *http.Request) {
	b, ok := a.load(w, r)
	if !ok {
		return
	}
	rev, ok := revParam(w, r)
	if !ok {
		return
	}
	if err := a.Svc.Store.RejectRevision(r.Context(), b.ID, rev); err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.reject", "baseline:"+strconv.FormatInt(b.ID, 10), map[string]any{"rev": rev})
	w.WriteHeader(http.StatusNoContent)
}

// syncNative brings the servers' own package managers in line, in the
// background of the request that changed something. A failure is logged;
// "Sync now" retries it.
func (a *API) syncNative(r *http.Request, ids []int64) {
	if a.Svc.Enqueue == nil || len(ids) == 0 {
		return
	}
	if _, err := a.Svc.SyncNative(context.WithoutCancel(r.Context()), ids, "baseline:"+actor(r)); err != nil {
		slog.Warn("baseline native lock sync", "err", err)
	}
}

// nativeLocks shows what Patchwright has set in a server's package manager
// and what a sync would change.
func (a *API) nativeLocks(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	have, err := a.Svc.Store.ListNativeLocks(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	plan, err := a.Svc.PlanNative(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": have, "plan": plan})
}

func (a *API) nativeSync(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	q, err := a.Svc.SyncNative(r.Context(), []int64{id}, "baseline:"+actor(r))
	if err != nil {
		storeError(w, err)
		return
	}
	a.audit(r, "baseline.native_sync", "server:"+strconv.FormatInt(id, 10), map[string]any{"queued": len(q)})
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": q})
}
