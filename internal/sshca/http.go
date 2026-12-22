package sshca

import (
	_ "embed"
	"net/http"
	"strings"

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
