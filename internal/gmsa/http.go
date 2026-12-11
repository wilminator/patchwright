package gmsa

import (
	"errors"
	"io"
	"net/http"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// API serves /api/v1/gmsa. Everything here acts on Active Directory with
// the integration account, so writes need a global admin; reads need a
// global viewer.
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
	h := func(pattern string, role model.Role, fn handlerFunc) { mux.Handle(pattern, auth.Require(role, fn)) }
	const v = "/api/v1/gmsa"
	h("GET "+v, model.RoleViewer, a.list)
	h("POST "+v, model.RoleAdmin, a.create)
	h("GET "+v+"/{id}", model.RoleViewer, a.get)
	h("PUT "+v+"/{id}", model.RoleAdmin, a.update)
	h("DELETE "+v+"/{id}", model.RoleAdmin, a.delete)
	h("POST "+v+"/{id}/check", model.RoleAdmin, a.check)
	h("POST "+v+"/{id}/provision", model.RoleAdmin, a.provision)
	h("POST "+v+"/{id}/teardown", model.RoleAdmin, a.teardown)
	h("POST "+v+"/{id}/hosts", model.RoleAdmin, a.addHost)
	h("DELETE "+v+"/{id}/hosts/{server_id}", model.RoleAdmin, a.removeHost)
}

// accountView is an account plus its recorded hosts.
type accountView struct {
	Account
	Principal string   `json:"principal"`
	Hosts     []Member `json:"hosts"`
}

func (a *API) view(r *http.Request, acct Account) (accountView, error) {
	ms, err := a.S.Store.ListMembers(r.Context(), acct.ID)
	return accountView{Account: acct, Principal: acct.Principal(), Hosts: ms}, err
}

func (a *API) list(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	all, err := a.S.Store.ListAccounts(r.Context())
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, api.Items(all))
	return nil
}

func (a *API) writeView(w http.ResponseWriter, r *http.Request, status int, acct Account) error {
	v, err := a.view(r, acct)
	if err != nil {
		return err
	}
	api.WriteJSON(w, status, v)
	return nil
}

func (a *API) create(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in Account
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	out, err := a.S.Create(r.Context(), in, p.Username)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusCreated, out)
}

func (a *API) get(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	acct, err := a.S.Store.GetAccount(r.Context(), id)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusOK, acct)
}

func (a *API) update(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var in Account
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	out, err := a.S.Update(r.Context(), id, in, p.Username)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusOK, out)
}

func (a *API) delete(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.S.Delete(r.Context(), id, p.Username); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) check(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	out, err := a.S.Check(r.Context(), id)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusOK, out)
}

func (a *API) provision(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	out, err := a.S.Provision(r.Context(), id, p.Username)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusOK, out)
}

func (a *API) teardown(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var req struct {
		Force bool `json:"force"`
	}
	if err := api.DecodeJSON(w, r, &req); err != nil && !isEmptyBody(err) {
		return err
	}
	out, err := a.S.Teardown(r.Context(), id, req.Force, p.Username)
	if err != nil {
		return err
	}
	return a.writeView(w, r, http.StatusOK, out)
}

func (a *API) addHost(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var req struct {
		ServerID int64 `json:"server_id"`
	}
	if err := api.DecodeJSON(w, r, &req); err != nil {
		return err
	}
	if req.ServerID <= 0 {
		return api.BadRequest("server_id is required")
	}
	out, err := a.S.AddServer(r.Context(), id, req.ServerID, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, out)
	return nil
}

func (a *API) removeHost(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	sid, err := api.PathID(r, "server_id")
	if err != nil {
		return err
	}
	n, err := a.S.RemoveServer(r.Context(), id, sid, p.Username)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, map[string]int{"removed": n})
	return nil
}

// isEmptyBody matches DecodeJSON's "request body is required".
func isEmptyBody(err error) bool {
	var e *api.Error
	return errors.As(err, &e) && e.Msg == "request body is required" || errors.Is(err, io.EOF)
}
