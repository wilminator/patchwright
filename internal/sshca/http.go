package sshca

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// hostScript is the guided script that sets a Linux server up to trust the
// CA. It is served by the API so a server needs only curl to get it.
//
//go:embed host/setup-ssh-ca.sh
var hostScript string

// urlPlaceholder in the script is replaced by the server's public URL.
const urlPlaceholder = "__PATCHWRIGHT_URL__"

// API serves the CA. Reading status and changing anything is admin-only.
// The trusted keys and the host script are public, like the agent
// downloads: a CA's public key is not a secret, and a server that is being
// set up has no Patchwright login. No response carries a private key.
type API struct {
	S         *Service
	PublicURL string
	// Setup runs the host setup on one server (see SetupServer), signing
	// in with the server's own credential. sudoPassword, when not empty,
	// is used for this run only.
	Setup func(ctx context.Context, serverID int64, o SetupOptions, sudoPassword string) (string, error)
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, p auth.Principal) error

func (h handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h(w, r, p); err != nil {
		api.WriteErr(w, err)
	}
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(pattern string, fn handlerFunc) {
		mux.Handle(pattern, auth.Require(model.RoleAdmin, fn))
	}
	const v = "/api/v1/ssh-ca"
	h("GET "+v, a.status)
	h("PUT "+v+"/settings", a.putSettings)
	h("POST "+v+"/rotate", a.rotate)
	h("POST "+v+"/setup", a.setup)
	mux.HandleFunc("GET "+v+"/trusted-keys", a.trustedKeys)
	mux.HandleFunc("GET "+v+"/setup.sh", a.script)
}

// statusResponse adds the one-line command the UI shows for a server.
type statusResponse struct {
	Status
	SetupCommand string `json:"setup_command"`
}

func (a *API) status(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	st, err := a.S.Status(r.Context())
	if err != nil {
		return err
	}
	base := strings.TrimRight(a.PublicURL, "/")
	if base == "" {
		base = "https://" + r.Host
	}
	api.WriteJSON(w, http.StatusOK, statusResponse{Status: st,
		SetupCommand: "curl -fsSL " + base + "/api/v1/ssh-ca/setup.sh -o setup-ssh-ca.sh && sudo sh setup-ssh-ca.sh"})
	return nil
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in struct {
		AutoRotate    *bool   `json:"auto_rotate"`
		RotateDays    *int    `json:"rotate_days"`
		OverlapDays   *int    `json:"overlap_days"`
		CertMinutes   *int    `json:"cert_minutes"`
		SourceAddress *string `json:"source_address"`
	}
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	cur, err := a.S.Store.Settings(r.Context())
	if err != nil {
		return err
	}
	if in.AutoRotate != nil {
		cur.AutoRotate = *in.AutoRotate
	}
	if in.RotateDays != nil {
		cur.RotateDays = *in.RotateDays
	}
	if in.OverlapDays != nil {
		cur.OverlapDays = *in.OverlapDays
	}
	if in.CertMinutes != nil {
		cur.CertMinutes = *in.CertMinutes
	}
	if in.SourceAddress != nil {
		cur.SourceAddress = strings.TrimSpace(*in.SourceAddress)
	}
	if err := a.S.PutSettings(r.Context(), p.Username, cur); err != nil {
		return api.BadRequest("%s", err.Error())
	}
	return a.status(w, r, p)
}

func (a *API) rotate(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in struct {
		// Immediately skips the overlap: for a suspected leak.
		Immediately bool `json:"immediately"`
	}
	if r.ContentLength != 0 {
		if err := api.DecodeJSON(w, r, &in); err != nil {
			return err
		}
	}
	if _, err := a.S.Rotate(r.Context(), p.Username, TriggerManual, in.Immediately); err != nil {
		return err
	}
	return a.status(w, r, p)
}

func (a *API) trustedKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := a.S.TrustedKeys(r.Context())
	if err != nil {
		api.WriteErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(keys))
}

func (a *API) script(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimRight(a.PublicURL, "/")
	if base == "" {
		base = "https://" + r.Host
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(strings.ReplaceAll(hostScript, urlPlaceholder, base)))
}

// maxSetupServers bounds one setup request: it runs while the caller waits.
const maxSetupServers = 50

// SetupResult is what the setup did on one server.
type SetupResult struct {
	ServerID int64  `json:"server_id"`
	OK       bool   `json:"ok"`
	Message  string `json:"message"`
	Output   string `json:"output,omitempty"`
}

func (a *API) setup(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if a.Setup == nil {
		return api.BadRequest("server setup is not available here")
	}
	var in struct {
		ServerIDs []int64 `json:"server_ids"`
		// Account gets passwordless sudo; empty means no sudo rule.
		Account      string `json:"account"`
		Group        bool   `json:"group"`
		Refresh      bool   `json:"refresh"`
		SudoPassword string `json:"sudo_password"`
	}
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	if len(in.ServerIDs) == 0 || len(in.ServerIDs) > maxSetupServers {
		return api.BadRequest("choose between 1 and %d servers", maxSetupServers)
	}
	if in.Account != "" && !ValidAccount(in.Account) {
		return api.BadRequest("the account name may only hold letters, digits and . _ @ \\ -")
	}
	if in.Refresh && !urlRE.MatchString(strings.TrimRight(a.PublicURL, "/")) {
		return api.BadRequest("the hourly refresh needs PATCHWRIGHT_PUBLIC_URL to be set")
	}
	if err := a.S.Ensure(r.Context()); err != nil {
		return err
	}
	results := make([]SetupResult, len(in.ServerIDs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, id := range in.ServerIDs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := SetupResult{ServerID: id}
			out, err := a.Setup(r.Context(), id, SetupOptions{Account: in.Account, Group: in.Group, Refresh: in.Refresh}, in.SudoPassword)
			res.Output = out
			if err != nil {
				res.Message = err.Error()
			} else {
				res.OK, res.Message = true, "set up"
			}
			results[i] = res
		}()
	}
	wg.Wait()
	ok := 0
	for _, r := range results {
		if r.OK {
			ok++
		}
	}
	details, _ := json.Marshal(map[string]any{"servers": in.ServerIDs, "account": in.Account, "group": in.Group,
		"refresh": in.Refresh, "typed_sudo_password": in.SudoPassword != "", "succeeded": ok, "failed": len(results) - ok})
	if a.S.Audit != nil {
		_ = a.S.Audit(context.WithoutCancel(r.Context()), model.AuditEntry{Actor: p.Username, Action: "sshca.setup", Target: "ssh-ca", Details: details})
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": results})
	return nil
}
