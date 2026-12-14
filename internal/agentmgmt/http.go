package agentmgmt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/agent"
	"github.com/wilminator/patchwright/internal/agent/deploy"
	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/gateway"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport"
)

// MaxTokenTTL caps enrollment token lifetime. A token is a key to join the
// fleet; a week covers "image a batch of machines this week".
const MaxTokenTTL = 7 * 24 * time.Hour

// API serves /api/v1/agents and /api/v1/servers/{id}/deploy-agent.
//
// RBAC follows internal/api: deploy and remove need operator on the
// specific server (CanOnServer); tokens, revoke and stale cleanup are not
// tied to one server's scope and need a global admin.
type API struct {
	M *Manager
	// Enqueue creates and queues a job (jobs.Runner.Enqueue).
	Enqueue func(ctx context.Context, j model.Job) (model.Job, error)
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, p auth.Principal) error

func (h handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h(w, r, p); err != nil {
		api.WriteErr(w, err)
	}
}

// Routes registers the endpoints. Session and CSRF middleware are
// expected to wrap the mux.
func (a *API) Routes(mux *http.ServeMux) {
	anyScope := func(pattern string, role model.Role, h handlerFunc) { mux.Handle(pattern, auth.RequireAny(role, h)) }
	global := func(pattern string, role model.Role, h handlerFunc) { mux.Handle(pattern, auth.Require(role, h)) }
	const v = "/api/v1"
	anyScope("GET "+v+"/agents", model.RoleViewer, a.list)
	anyScope("GET "+v+"/agents/install-command", model.RoleOperator, a.installCommand)
	anyScope("GET "+v+"/agents/{id}", model.RoleViewer, a.get)
	global("POST "+v+"/agents/enrollment-tokens", model.RoleAdmin, a.createToken)
	anyScope("POST "+v+"/servers/{id}/deploy-agent", model.RoleOperator, a.deployAgent)
	anyScope("POST "+v+"/agents/{id}/remove", model.RoleOperator, a.remove)
	global("POST "+v+"/agents/{id}/revoke", model.RoleAdmin, a.revoke)
	global("POST "+v+"/agents/cleanup-stale", model.RoleAdmin, a.cleanupStale)
	anyScope("GET "+v+"/agents/gateway-addresses", model.RoleViewer, a.getAddresses)
	global("PUT "+v+"/agents/gateway-addresses", model.RoleAdmin, a.putAddresses)
	global("POST "+v+"/agents/{id}/set-servers", model.RoleAdmin, a.setAgentServers)
	anyScope("POST "+v+"/agents/{id}/update", model.RoleOperator, a.updateOne)
	anyScope("POST "+v+"/agents/update", model.RoleOperator, a.updateMany)
}

// canSee reports whether p may see agent ag at role. Unlinked agents
// (enrolled with a token not bound to a server) belong to no group, so
// only global roles reach them.
func (a *API) canSee(ctx context.Context, p auth.Principal, ag Agent, role model.Role) (bool, error) {
	if ag.ServerID == nil {
		return p.Has(role), nil
	}
	srv, err := a.M.cfg.Core.GetServer(ctx, *ag.ServerID)
	if errors.Is(err, store.ErrNotFound) {
		return p.Has(role), nil
	}
	if err != nil {
		return false, err
	}
	return p.CanOnServer(role, srv.GroupIDs), nil
}

func (a *API) list(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	f := Filter{IncludeRemoved: r.URL.Query().Get("include_removed") == "true"}
	if s := r.URL.Query().Get("server_id"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return api.BadRequest("invalid server_id %q", s)
		}
		f.ServerID = &id
	}
	all, err := a.M.cfg.Store.List(r.Context(), f)
	if err != nil {
		return err
	}
	out := make([]Agent, 0, len(all))
	for _, ag := range all {
		ok, err := a.canSee(r.Context(), p, ag, model.RoleViewer)
		if err != nil {
			return err
		}
		if ok {
			out = append(out, ag)
		}
	}
	a.M.decorate(out)
	api.WriteJSON(w, http.StatusOK, api.Items(out))
	return nil
}

// load fetches an agent and applies the 404-vs-403 rule from internal/api:
// agents the caller cannot see do not exist for them.
func (a *API) load(r *http.Request, p auth.Principal, role model.Role) (Agent, error) {
	ag, err := a.M.cfg.Store.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return ag, err
	}
	if ok, err := a.canSee(r.Context(), p, ag, model.RoleViewer); err != nil || !ok {
		if err == nil {
			err = api.NotFound("agent not found")
		}
		return Agent{}, err
	}
	if ok, err := a.canSee(r.Context(), p, ag, role); err != nil || !ok {
		if err == nil {
			err = api.Forbidden("requires role " + string(role) + " on this agent's server")
		}
		return Agent{}, err
	}
	return ag, nil
}

func (a *API) get(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ag, err := a.load(r, p, model.RoleViewer)
	if err != nil {
		return err
	}
	l := []Agent{ag}
	a.M.decorate(l)
	api.WriteJSON(w, http.StatusOK, l[0])
	return nil
}

type tokenRequest struct {
	ServerID *int64 `json:"server_id"`
	TTL      string `json:"ttl"` // Go duration, e.g. "24h"; default 24h
	InstallOptions
}

type tokenResponse struct {
	Token     string    `json:"token"` // shown once; only its hash is stored
	ServerID  *int64    `json:"server_id"`
	ExpiresAt time.Time `json:"expires_at"`
	// Commands are ready-to-paste install one-liners with the token filled in.
	Commands map[string]string `json:"commands"`
}

func (a *API) createToken(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var req tokenRequest
	if err := api.DecodeJSON(w, r, &req); err != nil && !isEmptyBody(err) {
		return err
	}
	ttl := 24 * time.Hour
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 || d > MaxTokenTTL {
			return api.BadRequest("ttl must be a duration between 1s and %s", MaxTokenTTL)
		}
		ttl = d
	}
	if req.ServerID != nil {
		if _, err := a.M.cfg.Core.GetServer(r.Context(), *req.ServerID); err != nil {
			return err
		}
	}
	// Refuse before issuing a token: a token whose install command points
	// at 127.0.0.1 is a token wasted.
	if _, err := a.M.installServers(r.Context(), req.AllowLocalhost); err != nil {
		return err
	}
	if err := checkProxy(req.Proxy); err != nil {
		return err
	}
	tok, err := gateway.IssueEnrollmentToken(r.Context(), a.M.cfg.Store, ttl, req.ServerID, p.Username)
	if err != nil {
		return err
	}
	// Audit the hash prefix, never the token: enough to correlate with the
	// tokens table, useless for enrolling.
	a.M.audit(r.Context(), p.Username, "agent.token.create", "enrollment_token:"+gateway.HashToken(tok)[:12],
		map[string]any{"server_id": req.ServerID, "ttl": ttl.String()})
	cmds := map[string]string{}
	for _, osName := range []string{"linux", "windows"} {
		c, err := a.M.InstallCommand(r.Context(), osName, tok, req.InstallOptions)
		if err != nil {
			return err
		}
		cmds[osName] = c
	}
	api.WriteJSON(w, http.StatusCreated, tokenResponse{Token: tok, ServerID: req.ServerID, ExpiresAt: time.Now().Add(ttl).UTC(), Commands: cmds})
	return nil
}

func isEmptyBody(err error) bool {
	var e *api.Error
	return errors.As(err, &e) && e.Msg == "request body is required"
}

func (a *API) deployAgent(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.checkServer(r.Context(), p, id, model.RoleOperator); err != nil {
		return err
	}
	var params DeployParams
	if err := api.DecodeJSON(w, r, &params); err != nil && !isEmptyBody(err) {
		return err
	}
	// Where the host downloads the agent from, which gateway it obeys and
	// what it must trust decide who gets root on it. An operator may deploy
	// the agent, but only with the server's own settings: otherwise they
	// could install any program as root, or hand the host to their own
	// gateway.
	if !p.Has(model.RoleAdmin) && params.redirects() {
		return api.Forbidden("choosing the download URL, gateway addresses, CA fingerprint, checksums or proxy requires the global admin role")
	}
	// Check the addresses now, so the operator gets a 400 with the reason
	// instead of a job that fails a minute later.
	gw, err := params.servers(r.Context(), a.M)
	if err != nil {
		return err
	}
	if err := CheckReachable(gw, params.AllowLocalhost); err != nil {
		return err
	}
	if err := checkProxy(params.Proxy); err != nil {
		return err
	}
	return a.enqueue(w, r, p, model.JobDeployAgent, id, params)
}

// redirects reports whether the parameters replace where the agent comes
// from or whom it talks to.
func (p DeployParams) redirects() bool {
	return len(p.GatewayServers) > 0 || p.GatewayURL != "" || p.DownloadURL != "" ||
		p.CAFingerprint != "" || len(p.SHA256) > 0 || p.Proxy != ""
}

type removeRequest struct {
	Mode        string `json:"mode"`
	Purge       bool   `json:"purge"`
	KeepAccount bool   `json:"keep_account"`
}

func (a *API) remove(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ag, err := a.load(r, p, model.RoleOperator)
	if err != nil {
		return err
	}
	var req removeRequest
	if err := api.DecodeJSON(w, r, &req); err != nil && !isEmptyBody(err) {
		return err
	}
	params := RemoveParams{AgentID: ag.ID, Mode: req.Mode, Purge: req.Purge, KeepAccount: req.KeepAccount}
	if err := params.Validate(); err != nil {
		return api.BadRequest("%v", err)
	}
	if ag.Status == StatusRemoved {
		return &api.Error{Status: http.StatusConflict, Code: "conflict", Msg: "agent is already removed"}
	}
	if ag.ServerID == nil {
		res, err := a.M.RemoveUnlinked(r.Context(), ag, params, p.Username)
		if err != nil {
			return err
		}
		api.WriteJSON(w, http.StatusOK, res)
		return nil
	}
	return a.enqueue(w, r, p, JobRemoveAgent, *ag.ServerID, params)
}

func (a *API) revoke(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ag, err := a.M.Revoke(r.Context(), r.PathValue("id"), p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, ag)
	return nil
}

type staleRequest struct {
	OlderThanDays int  `json:"older_than_days"`
	DryRun        bool `json:"dry_run"`
}

func (a *API) cleanupStale(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var req staleRequest
	if err := api.DecodeJSON(w, r, &req); err != nil {
		return err
	}
	if req.OlderThanDays < 1 {
		return api.BadRequest("older_than_days must be at least 1")
	}
	res, err := a.M.CleanupStale(r.Context(), time.Duration(req.OlderThanDays)*24*time.Hour, req.DryRun, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, res)
	return nil
}

func (a *API) installCommand(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	osName := r.URL.Query().Get("os")
	if osName != "linux" && osName != "windows" {
		return api.BadRequest("os must be linux or windows")
	}
	q := r.URL.Query()
	opts := InstallOptions{AllowLocalhost: q.Get("allow_localhost") == "true", Proxy: q.Get("proxy")}
	if err := checkProxy(opts.Proxy); err != nil {
		return err
	}
	cmd, err := a.M.InstallCommand(r.Context(), osName, "", opts)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, map[string]string{"os": osName, "command": cmd})
	return nil
}

func (a *API) updateOne(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ag, err := a.load(r, p, model.RoleOperator)
	if err != nil {
		return err
	}
	res := a.M.UpdateAgent(r.Context(), ag, p.Username)
	api.WriteJSON(w, http.StatusOK, res)
	return nil
}

type updateManyRequest struct {
	// AgentIDs picks agents one by one; GroupID adds every agent whose
	// server is in that group. With neither, every agent the caller may
	// operate is a candidate. Agents that are already current are reported
	// as skipped, never touched.
	AgentIDs []string `json:"agent_ids"`
	GroupID  *int64   `json:"group_id"`
}

type updateManyResponse struct {
	Results []UpdateResult `json:"results"`
	Started int            `json:"started"`
	Skipped int            `json:"skipped"`
	Failed  int            `json:"failed"`
}

func (a *API) updateMany(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var req updateManyRequest
	if err := api.DecodeJSON(w, r, &req); err != nil && !isEmptyBody(err) {
		return err
	}
	all, err := a.M.cfg.Store.List(r.Context(), Filter{})
	if err != nil {
		return err
	}
	byID := map[string]Agent{}
	for _, ag := range all {
		byID[ag.ID] = ag
	}
	explicit := len(req.AgentIDs) > 0 || req.GroupID != nil
	var picked []Agent
	seen := map[string]bool{}
	add := func(ag Agent) {
		if !seen[ag.ID] {
			seen[ag.ID] = true
			picked = append(picked, ag)
		}
	}
	for _, id := range req.AgentIDs {
		ag, ok := byID[id]
		if !ok {
			return api.NotFound("agent " + id + " not found")
		}
		add(ag)
	}
	if req.GroupID != nil || !explicit {
		for _, ag := range all {
			if ag.Status != StatusActive {
				continue
			}
			if req.GroupID != nil {
				if ag.ServerID == nil {
					continue
				}
				srv, err := a.M.cfg.Core.GetServer(r.Context(), *ag.ServerID)
				if err != nil || !slices.Contains(srv.GroupIDs, *req.GroupID) {
					continue
				}
			}
			add(ag)
		}
	}
	// Only agents the caller may operate; asking for one they may not is an
	// error, picking them up through "everything" or a group just skips them.
	var allowed []Agent
	for _, ag := range picked {
		ok, err := a.canSee(r.Context(), p, ag, model.RoleOperator)
		if err != nil {
			return err
		}
		switch {
		case ok:
			allowed = append(allowed, ag)
		case slices.Contains(req.AgentIDs, ag.ID):
			return api.Forbidden("requires role operator on the server of agent " + ag.ID)
		}
	}
	// Agents that need nothing are left out of the answer when the request
	// was "everything" or a group, so the report lists real work only.
	live := a.M.live()
	now := time.Now()
	var todo []Agent
	for _, ag := range allowed {
		a.M.decorateUpdate(&ag, live, now)
		if len(req.AgentIDs) == 0 && !ag.Outdated {
			continue
		}
		todo = append(todo, ag)
	}
	resp := updateManyResponse{Results: a.M.UpdateAgents(r.Context(), todo, p.Username)}
	if resp.Results == nil {
		resp.Results = []UpdateResult{}
	}
	for _, res := range resp.Results {
		switch res.Status {
		case ResultStarted:
			resp.Started++
		case ResultSkipped:
			resp.Skipped++
		default:
			resp.Failed++
		}
	}
	api.WriteJSON(w, http.StatusOK, resp)
	return nil
}

func (a *API) checkServer(ctx context.Context, p auth.Principal, id int64, role model.Role) error {
	s, err := a.M.cfg.Core.GetServer(ctx, id)
	if err != nil {
		return err
	}
	if p.CanOnServer(role, s.GroupIDs) {
		return nil
	}
	if !p.CanOnServer(model.RoleViewer, s.GroupIDs) {
		return api.NotFound("server not found")
	}
	return api.Forbidden("requires role " + string(role) + " on this server")
}

func (a *API) enqueue(w http.ResponseWriter, r *http.Request, p auth.Principal, kind model.JobKind, serverID int64, params any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	j, err := a.Enqueue(r.Context(), model.Job{Kind: kind, ServerID: serverID, Params: raw, RequestedBy: p.Username})
	if errors.Is(err, store.ErrConflict) {
		return &api.Error{Status: http.StatusConflict, Code: "conflict", Msg: "the server already has an active job"}
	}
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusAccepted, j)
	return nil
}

// InstallOptions are the optional parts of an install command.
type InstallOptions struct {
	// AllowLocalhost permits loopback gateway addresses (an agent on the
	// Patchwright machine itself); see CheckReachable.
	AllowLocalhost bool `json:"allow_localhost"`
	// Proxy becomes install --proxy (see agent.Config.Proxy).
	Proxy string `json:"proxy"`
}

// checkProxy validates a proxy setting before it ends up in a command.
func checkProxy(p string) error {
	if _, err := agent.ParseProxy(p); err != nil {
		return api.BadRequest("%v", err)
	}
	return nil
}

// proxyPassword returns the password in a proxy URL, for redaction.
func proxyPassword(p string) string {
	u, err := agent.ParseProxy(p)
	if err != nil || u == nil || u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return pw
}

// addressesResponse is GET /agents/gateway-addresses.
type addressesResponse struct {
	Servers  []string `json:"servers"`  // what agents get now
	Source   string   `json:"source"`   // SourceStored or SourceConfig
	Defaults []string `json:"defaults"` // from the configuration
	Loopback []string `json:"loopback"` // entries of Servers that are loopback
}

func (a *API) getAddresses(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	list, src, err := a.M.EffectiveServers(r.Context())
	if err != nil {
		return err
	}
	out := addressesResponse{Servers: list, Source: src, Defaults: a.M.cfg.GatewayAddrs, Loopback: []string{}}
	if out.Servers == nil {
		out.Servers = []string{}
	}
	if out.Defaults == nil {
		out.Defaults = []string{}
	}
	for _, s := range list {
		if gateway.IsLoopbackAddr(s) {
			out.Loopback = append(out.Loopback, s)
		}
	}
	api.WriteJSON(w, http.StatusOK, out)
	return nil
}

type addressesRequest struct {
	Servers        []string `json:"servers"`
	Push           *bool    `json:"push"` // default true
	AllowLocalhost bool     `json:"allow_localhost"`
}

func (a *API) putAddresses(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var req addressesRequest
	if err := api.DecodeJSON(w, r, &req); err != nil {
		return err
	}
	push := req.Push == nil || *req.Push
	res, err := a.M.SetGatewayServers(r.Context(), trimAll(req.Servers), push, req.AllowLocalhost, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, res)
	return nil
}

type agentServersRequest struct {
	// Servers is the agent's own list; empty means "follow the fleet-wide
	// list again".
	Servers        []string `json:"servers"`
	AllowLocalhost bool     `json:"allow_localhost"`
}

func (a *API) setAgentServers(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ag, err := a.M.cfg.Store.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if ag.Status != StatusActive {
		return &api.Error{Status: http.StatusConflict, Code: "conflict", Msg: "agent is " + ag.Status}
	}
	var req agentServersRequest
	if err := api.DecodeJSON(w, r, &req); err != nil && !isEmptyBody(err) {
		return err
	}
	res, err := a.M.SetAgentServers(r.Context(), ag, trimAll(req.Servers), req.AllowLocalhost, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, res)
	return nil
}

func trimAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// TokenPlaceholder stands in for the token in commands shown without one.
const TokenPlaceholder = "<ENROLLMENT_TOKEN>"

// InstallCommand renders the manual install one-liner for osName. With an
// empty token it contains TokenPlaceholder, to be replaced with a token
// from POST /agents/enrollment-tokens.
//
// The token goes in an environment variable, not --token, so it does not
// show in the process list (same as the deploy script). Run it as root /
// from an elevated PowerShell. For a checksum-verified install use the
// deploy script (deploy.Script) instead; this is the short version.
func (m *Manager) InstallCommand(ctx context.Context, osName, token string, o InstallOptions) (string, error) {
	servers, err := m.installServers(ctx, o.AllowLocalhost)
	if err != nil {
		return "", err
	}
	if m.cfg.DownloadBaseURL == "" {
		return "", api.BadRequest("PATCHWRIGHT_PUBLIC_URL is not set, so there is no URL to download the agent from")
	}
	fp, err := m.cfg.Store.CAFingerprint(ctx)
	if err != nil {
		return "", fmt.Errorf("read gateway CA fingerprint: %w", err)
	}
	if token == "" {
		token = TokenPlaceholder
	}
	base := strings.TrimRight(m.cfg.DownloadBaseURL, "/") + "/agent/v1/download/"
	// One --server per address, primary first, then the optional proxy.
	flags := func(quote func(string) string) string {
		var b strings.Builder
		for _, s := range servers {
			b.WriteString(" --server " + quote(s))
		}
		if o.Proxy != "" {
			b.WriteString(" --proxy " + quote(o.Proxy))
		}
		if m.cfg.AllowUnsignedAgents {
			b.WriteString(" --allow-unsigned-updates")
		}
		return b.String()
	}
	pin := m.downloadPin()
	psPrefix := ""
	if pin.IsSet() {
		psPrefix = pin.WindowsPinOneLiner() + "; "
	}
	switch osName {
	case "linux":
		curl := "curl -fsSL"
		if pin.IsSet() {
			curl += " -k --pinnedpubkey " + shQuote(pin.SPKI)
		}
		return fmt.Sprintf(`A=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && `+curl+` -o /tmp/patchwright-agent %slinux/$A && chmod 0755 /tmp/patchwright-agent && printf '%%s' %s | sudo /tmp/patchwright-agent install --token-file -%s --ca-fingerprint %s && rm -f /tmp/patchwright-agent`,
			base, shQuote(token), flags(shQuote), shQuote(fp)), nil
	case "windows":
		return fmt.Sprintf(psPrefix+`$f = Join-Path $env:TEMP 'patchwright-agent.exe'; Invoke-WebRequest -UseBasicParsing -Uri %s -OutFile $f; $env:%s = %s; & $f install%s --ca-fingerprint %s; Remove-Item Env:\%s; Remove-Item $f`,
			psQuote(base+"windows/amd64"), deploy.TokenEnv, psQuote(token), flags(psQuote), psQuote(fp), deploy.TokenEnv), nil
	}
	return "", fmt.Errorf("unsupported os %q", osName)
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psQuote(s string) string { return transport.QuotePowerShell(s) }
