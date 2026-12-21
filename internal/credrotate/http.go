package credrotate

import (
	"net/http"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/gmsa"
	"github.com/wilminator/patchwright/internal/model"
)

// API serves credential rotation. Credentials are global-admin only, and so
// is everything here. No response carries a password.
type API struct{ S *Service }

type handlerFunc func(w http.ResponseWriter, r *http.Request, p auth.Principal) error

func (h handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	if err := h(w, r, p); err != nil {
		api.WriteErr(w, err)
	}
}

// Routes registers the endpoints.
func (a *API) Routes(mux *http.ServeMux) {
	h := func(pattern string, fn handlerFunc) { mux.Handle(pattern, auth.Require(model.RoleAdmin, fn)) }
	const v = "/api/v1"
	h("GET "+v+"/credential-rotation", a.list)
	h("GET "+v+"/credentials/{id}/rotation", a.get)
	h("PUT "+v+"/credentials/{id}/rotation", a.put)
	h("DELETE "+v+"/credentials/{id}/rotation", a.remove)
	h("POST "+v+"/credentials/{id}/rotation/check", a.check)
	h("POST "+v+"/credentials/{id}/rotation/rotate", a.rotate)
}

func (a *API) list(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	cs, err := a.S.Store.List(r.Context())
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, api.Items(cs))
	return nil
}

func (a *API) get(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	c, err := a.S.Store.Get(r.Context(), id)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, c)
	return nil
}

type putInput struct {
	AutoRotate     *bool      `json:"auto_rotate"`
	IntervalDays   *int       `json:"interval_days"`
	RotateOnSubmit *bool      `json:"rotate_on_submit"`
	LDAP           *gmsa.Conn `json:"ldap"`
	UserDN         *string    `json:"user_dn"`
	// RotateNow runs a rotation right after saving.
	RotateNow bool `json:"rotate_now"`
}

type putResponse struct {
	Config
	Result *Outcome `json:"result,omitempty"`
}

func (a *API) put(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var in putInput
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	cred, err := a.S.GetCredential(r.Context(), id)
	if err != nil {
		return err
	}
	if cred.Kind == model.CredSSHKey {
		return api.BadRequest("SSH key credentials have no password to rotate")
	}
	// Start from what is saved, or the defaults for a new setup.
	cfg, err := a.S.Store.Get(r.Context(), id)
	if err != nil {
		cfg = Config{CredentialID: id, IntervalDays: 30, RotateOnSubmit: true}
	}
	if in.AutoRotate != nil {
		cfg.AutoRotate = *in.AutoRotate
	}
	if in.IntervalDays != nil {
		cfg.IntervalDays = *in.IntervalDays
	}
	if in.RotateOnSubmit != nil {
		cfg.RotateOnSubmit = *in.RotateOnSubmit
	}
	if in.LDAP != nil {
		cfg.LDAP = *in.LDAP
	}
	if in.UserDN != nil {
		cfg.UserDN = *in.UserDN
	}
	cfg, err = cfg.Validate(cred.Username)
	if err != nil {
		return api.BadRequest("%s", err.Error())
	}
	saved, err := a.S.Store.Put(r.Context(), cfg)
	if err != nil {
		return err
	}
	a.S.audit(r.Context(), p.Username, "credential.rotation.configure", id, map[string]any{
		"name": cred.Name, "auto_rotate": saved.AutoRotate, "interval_days": saved.IntervalDays,
		"rotate_on_submit": saved.RotateOnSubmit, "ldap_url": saved.LDAP.URL,
	})
	resp := putResponse{Config: saved}
	if in.RotateNow {
		o, err := a.S.Rotate(r.Context(), id, p.Username, TriggerManual)
		if err != nil {
			return api.BadRequest("%s", err.Error())
		}
		resp.Result = &o
		if after, err := a.S.Store.Get(r.Context(), id); err == nil {
			resp.Config = after
		}
	}
	api.WriteJSON(w, http.StatusOK, resp)
	return nil
}

func (a *API) remove(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.S.Store.Delete(r.Context(), id); err != nil {
		return err
	}
	a.S.audit(r.Context(), p.Username, "credential.rotation.remove", id, map[string]any{})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) check(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	o, err := a.S.Check(r.Context(), id, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, o)
	return nil
}

func (a *API) rotate(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	o, err := a.S.Rotate(r.Context(), id, p.Username, TriggerManual)
	if err != nil {
		return api.BadRequest("%s", err.Error())
	}
	api.WriteJSON(w, http.StatusOK, o)
	return nil
}
