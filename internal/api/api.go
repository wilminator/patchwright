// Package api implements Patchwright's REST API (docs/api.md) for servers,
// jobs, credentials, reboot dependencies, groups and the audit log.
// Authentication endpoints live in the auth package; this package assumes
// auth's session middleware already put a Principal in the request context.
//
// Authorization has two layers (docs/architecture.md §7.2):
//
//  1. The route wrapper (auth.Require / auth.RequireAny) rejects callers
//     who hold the role nowhere at all.
//  2. Each handler then checks the specific server with
//     Principal.CanOnServer, because a user may be "operator on group
//     web-prod" and nothing else. Lists are filtered to the servers the
//     caller can see.
//
// Reads of a server the caller cannot see return 404, not 403, so users
// cannot probe which server ids exist outside their groups. Mutations of a
// server the caller can see but not change return 403.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/vault"
)

// JobQueue is the part of jobs.Runner the API needs. An interface so
// handler tests do not need River or Postgres.
type JobQueue interface {
	Enqueue(ctx context.Context, j model.Job) (model.Job, error)
	Cancel(ctx context.Context, id int64) (model.Job, error)
}

// Deps are the API's collaborators.
type Deps struct {
	Store  store.Store
	Sealer vault.Sealer // seals credential secrets on create/replace
	Jobs   JobQueue
	Logger *slog.Logger
	// BundleRetentionDays reports the error-bundle retention setting
	// (0 = forever). Optional; nil means forever. Read on every request, so
	// a change in /settings applies at once.
	BundleRetentionDays func(ctx context.Context) int
	// AfterSecretSet runs after an admin stores a credential's password
	// (create or replace). It may change the password again (rotation); its
	// result, if not nil, is returned to the caller as "rotation".
	AfterSecretSet func(ctx context.Context, credentialID int64, actor string) any
}

// API holds the handlers.
type API struct {
	st     store.Store
	sealer vault.Sealer
	jobs   JobQueue
	log    *slog.Logger

	bundleDays     func(ctx context.Context) int
	afterSecretSet func(ctx context.Context, credentialID int64, actor string) any
}

// New builds the API.
func New(d Deps) *API {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	return &API{st: d.Store, sealer: d.Sealer, jobs: d.Jobs, log: d.Logger, bundleDays: d.BundleRetentionDays, afterSecretSet: d.AfterSecretSet}
}

// handlerFunc is a handler that returns its error instead of writing it,
// so every handler reports errors the same way (WriteErr).
type handlerFunc func(w http.ResponseWriter, r *http.Request, p auth.Principal) error

func (h handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context()) // the Require wrapper guarantees it
	if err := h(w, r, p); err != nil {
		WriteErr(w, err)
	}
}

// Routes registers every endpoint under /api/v1.
//
// "anyScope" routes use auth.RequireAny: a group-scoped role is enough to
// get in, and the handler filters or checks per server. "global" routes
// use auth.Require: credentials, groups and the audit log are not tied to
// servers, so only a global role makes sense for them.
func (a *API) Routes(mux *http.ServeMux) {
	anyScope := func(pattern string, role model.Role, h handlerFunc) {
		mux.Handle(pattern, auth.RequireAny(role, h))
	}
	global := func(pattern string, role model.Role, h handlerFunc) {
		mux.Handle(pattern, auth.Require(role, h))
	}
	const v = "/api/v1"

	// Servers
	anyScope("GET "+v+"/servers", model.RoleViewer, a.listServers)
	global("POST "+v+"/servers", model.RoleAdmin, a.createServer)
	anyScope("POST "+v+"/servers/scan", model.RoleOperator, a.bulkScan)
	anyScope("GET "+v+"/servers/{id}", model.RoleViewer, a.getServer)
	anyScope("PATCH "+v+"/servers/{id}", model.RoleAdmin, a.updateServer)
	anyScope("DELETE "+v+"/servers/{id}", model.RoleAdmin, a.deleteServer)
	anyScope("POST "+v+"/servers/{id}/host-key/accept", model.RoleAdmin, a.acceptHostKey)
	anyScope("DELETE "+v+"/servers/{id}/host-key", model.RoleAdmin, a.resetHostKey)
	anyScope("GET "+v+"/servers/{id}/packages", model.RoleViewer, a.listPackages)
	anyScope("GET "+v+"/servers/{id}/updates", model.RoleViewer, a.listUpdates)
	anyScope("POST "+v+"/servers/{id}/scan", model.RoleOperator, a.jobOnServer(model.JobScan))
	anyScope("POST "+v+"/servers/{id}/install", model.RoleOperator, a.jobOnServer(model.JobInstall))
	anyScope("POST "+v+"/servers/{id}/reboot", model.RoleOperator, a.jobOnServer(model.JobReboot))

	// Reboot dependencies
	anyScope("GET "+v+"/reboot-dependencies", model.RoleViewer, a.listRebootDeps)
	anyScope("POST "+v+"/reboot-dependencies", model.RoleAdmin, a.addRebootDep)
	anyScope("DELETE "+v+"/reboot-dependencies", model.RoleAdmin, a.deleteRebootDep)

	// Jobs
	anyScope("GET "+v+"/jobs", model.RoleViewer, a.listJobs)
	anyScope("GET "+v+"/jobs/{id}", model.RoleViewer, a.getJob)
	anyScope("POST "+v+"/jobs/{id}/cancel", model.RoleOperator, a.cancelJob)

	// Error bundles (post-mortem data for failed jobs), and service
	// accounts with the API keys scripts use.
	anyScope("GET "+v+"/error-bundles", model.RoleOperator, a.listBundles)
	anyScope("GET "+v+"/error-bundles/{id}", model.RoleOperator, a.getBundle)
	svc := func(pattern string, h handlerFunc) { mux.Handle(pattern, auth.RequireServiceAdmin(h)) }
	svc("GET "+v+"/service-accounts", a.listServiceAccounts)
	svc("POST "+v+"/service-accounts", a.createServiceAccount)
	svc("PATCH "+v+"/service-accounts/{id}", a.updateServiceAccount)
	svc("DELETE "+v+"/service-accounts/{id}", a.deleteServiceAccount)
	svc("POST "+v+"/service-accounts/{id}/keys", a.createKey)
	svc("DELETE "+v+"/service-accounts/{id}/keys/{key_id}", a.deleteKey)
	svc("GET "+v+"/api-scopes", a.listScopes)

	// Credentials
	global("GET "+v+"/credentials", model.RoleAdmin, a.listCredentials)
	global("POST "+v+"/credentials", model.RoleAdmin, a.createCredential)
	global("PATCH "+v+"/credentials/{id}", model.RoleAdmin, a.updateCredential)
	global("DELETE "+v+"/credentials/{id}", model.RoleAdmin, a.deleteCredential)

	// Groups: anyone with a role can list the groups they belong to;
	// only global admins change groups (a group admin who could edit
	// membership could pull any server into their own scope).
	anyScope("GET "+v+"/groups", model.RoleViewer, a.listGroups)
	anyScope("GET "+v+"/groups/{id}", model.RoleViewer, a.getGroup)
	global("POST "+v+"/groups", model.RoleAdmin, a.createGroup)
	global("PATCH "+v+"/groups/{id}", model.RoleAdmin, a.updateGroup)
	global("DELETE "+v+"/groups/{id}", model.RoleAdmin, a.deleteGroup)
	anyScope("GET "+v+"/saved-searches", model.RoleViewer, a.listSavedSearches)
	anyScope("POST "+v+"/saved-searches", model.RoleViewer, a.createSavedSearch)
	anyScope("DELETE "+v+"/saved-searches/{id}", model.RoleViewer, a.deleteSavedSearch)

	// Audit
	global("GET "+v+"/audit", model.RoleAdmin, a.listAudit)
}

// scopeGroups returns the group ids on which p holds at least role, for
// filtering lists. all=true means p holds the role globally: no filter.
func scopeGroups(p auth.Principal, role model.Role) (ids []int64, all bool) {
	if p.Has(role) {
		return nil, true
	}
	ids = []int64{}
	for g, have := range p.GroupRoles {
		if have.Rank() >= role.Rank() {
			ids = append(ids, g)
		}
	}
	return ids, false
}

// visibleServerIDs is the set of server ids p can see at role. all=true
// means every server (and the set is nil).
func (a *API) visibleServerIDs(ctx context.Context, p auth.Principal, role model.Role) (set map[int64]bool, all bool, err error) {
	groups, all := scopeGroups(p, role)
	if all {
		return nil, true, nil
	}
	set = map[int64]bool{}
	if len(groups) == 0 {
		return set, false, nil
	}
	srvs, err := a.st.ListServers(ctx, store.ServerFilter{GroupIDs: groups})
	if err != nil {
		return nil, false, err
	}
	for _, s := range srvs {
		set[s.ID] = true
	}
	return set, false, nil
}

// serverFor loads server id and checks that p holds role on it. If p
// cannot even view it, the answer is 404 (see package doc); if p can view
// it but lacks role, 403.
func (a *API) serverFor(ctx context.Context, p auth.Principal, id int64, role model.Role) (model.Server, error) {
	s, err := a.st.GetServer(ctx, id)
	if err != nil {
		return s, err
	}
	if p.CanOnServer(role, s.GroupIDs) {
		return s, nil
	}
	if !p.CanOnServer(model.RoleViewer, s.GroupIDs) {
		return model.Server{}, NotFound("server not found")
	}
	return model.Server{}, Forbidden("requires role " + string(role) + " on this server")
}

// audit records a mutation. A failed audit write is logged loudly but does
// not fail the request: the change already happened, and reporting an
// error would make the client retry a change that succeeded.
func (a *API) audit(ctx context.Context, p auth.Principal, action, target string, details any) {
	var raw json.RawMessage
	if details != nil {
		b, err := json.Marshal(details)
		if err == nil {
			raw = b
		}
	}
	if err := a.st.Audit(context.WithoutCancel(ctx), model.AuditEntry{
		Actor: p.Username, Action: action, Target: target, Details: raw,
	}); err != nil {
		a.log.Error("api: audit write failed", "action", action, "target", target, "err", err)
	}
}
