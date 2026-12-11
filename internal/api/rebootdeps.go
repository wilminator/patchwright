package api

import (
	"net/http"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// listRebootDeps returns dependency rules (server or group ends).
// Group-scoped users see only rules whose ends they can all see (both
// servers, and any group end must be one of their groups), so a rule never
// reveals a server or group outside their scope.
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
	sees := func(server, group int64) bool {
		if group != 0 {
			return canSeeGroup(p, group)
		}
		return visible[server]
	}
	for _, d := range deps {
		if all || (sees(d.BeforeServerID, d.BeforeGroupID) && sees(d.AfterServerID, d.AfterGroupID)) {
			out = append(out, d)
		}
	}
	WriteJSON(w, http.StatusOK, Items(out))
	return nil
}

// rebootDepInput decodes and authorizes a rule. A server end needs admin on
// that server, since the rule changes when it may reboot. A group end needs
// global admin, like editing groups: the rule applies to every member,
// including servers added to the group later.
func (a *API) rebootDepInput(w http.ResponseWriter, r *http.Request, p auth.Principal) (model.RebootDependency, error) {
	var d model.RebootDependency
	if err := DecodeJSON(w, r, &d); err != nil {
		return d, err
	}
	if !d.Valid() {
		return d, BadRequest("each end needs exactly one of before_server_id/before_group_id and after_server_id/after_group_id")
	}
	if d.BeforeServerID != 0 && d.BeforeServerID == d.AfterServerID {
		return d, BadRequest("a server cannot depend on itself")
	}
	if d.BeforeGroupID != 0 && d.BeforeGroupID == d.AfterGroupID {
		return d, BadRequest("a group cannot depend on itself")
	}
	if d.HasGroup() && !p.Has(model.RoleAdmin) {
		return d, Forbidden("dependencies on groups require the global admin role")
	}
	for _, id := range []int64{d.BeforeServerID, d.AfterServerID} {
		if id == 0 {
			continue
		}
		if _, err := a.serverFor(r.Context(), p, id, model.RoleAdmin); err != nil {
			return d, err
		}
	}
	return d, nil
}

// depTarget names the audit target: the "after" end, which is what the
// rule constrains.
func depTarget(d model.RebootDependency) string {
	if d.AfterGroupID != 0 {
		return groupTarget(d.AfterGroupID)
	}
	return serverTarget(d.AfterServerID)
}

func (a *API) addRebootDep(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	d, err := a.rebootDepInput(w, r, p)
	if err != nil {
		return err
	}
	if err := a.st.AddRebootDependency(r.Context(), d); err != nil {
		return err // ErrConflict -> 409 on a cycle
	}
	a.audit(r.Context(), p, "reboot_dependency.create", depTarget(d), d)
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
	a.audit(r.Context(), p, "reboot_dependency.delete", depTarget(d), d)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
