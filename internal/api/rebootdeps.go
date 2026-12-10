package api

import (
	"net/http"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// listRebootDeps returns dependency edges. Group-scoped users see only
// edges whose two servers they can both see, so an edge never reveals a
// server outside their scope.
func (a *API) listRebootDeps(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	sid, err := queryID(r, "server_id")
	if err != nil {
		return err
	}
	visible, all, err := a.visibleServerIDs(r.Context(), p, model.RoleViewer)
	if err != nil {
		return err
	}
	if sid != nil && !all && !visible[*sid] {
		return NotFound("server not found")
	}
	deps, err := a.st.ListRebootDependencies(r.Context(), sid)
	if err != nil {
		return err
	}
	out := make([]model.RebootDependency, 0, len(deps))
	for _, d := range deps {
		if all || (visible[d.BeforeServerID] && visible[d.AfterServerID]) {
			out = append(out, d)
		}
	}
	WriteJSON(w, http.StatusOK, Items(out))
	return nil
}

// rebootDepInput decodes and authorizes an edge: the caller must be admin
// on both servers, since the edge changes when each may reboot.
func (a *API) rebootDepInput(w http.ResponseWriter, r *http.Request, p auth.Principal) (model.RebootDependency, error) {
	var d model.RebootDependency
	if err := DecodeJSON(w, r, &d); err != nil {
		return d, err
	}
	if d.BeforeServerID <= 0 || d.AfterServerID <= 0 {
		return d, BadRequest("before_server_id and after_server_id are required")
	}
	if d.BeforeServerID == d.AfterServerID {
		return d, BadRequest("a server cannot depend on itself")
	}
	for _, id := range []int64{d.BeforeServerID, d.AfterServerID} {
		if _, err := a.serverFor(r.Context(), p, id, model.RoleAdmin); err != nil {
			return d, err
		}
	}
	return d, nil
}

func (a *API) addRebootDep(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	d, err := a.rebootDepInput(w, r, p)
	if err != nil {
		return err
	}
	if err := a.st.AddRebootDependency(r.Context(), d); err != nil {
		return err // ErrConflict -> 409 on a cycle
	}
	a.audit(r.Context(), p, "reboot_dependency.create", serverTarget(d.AfterServerID), d)
	WriteJSON(w, http.StatusCreated, d)
	return nil
}

func (a *API) deleteRebootDep(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	d, err := a.rebootDepInput(w, r, p)
	if err != nil {
		return err
	}
	if err := a.st.DeleteRebootDependency(r.Context(), d); err != nil {
		return err
	}
	a.audit(r.Context(), p, "reboot_dependency.delete", serverTarget(d.AfterServerID), d)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
