package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// canSeeGroup: global viewers see every group; others see the groups they
// hold a role on.
func canSeeGroup(p auth.Principal, id int64) bool {
	if p.Has(model.RoleViewer) {
		return true
	}
	_, ok := p.GroupRoles[id]
	return ok
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	gs, err := a.st.ListGroups(r.Context())
	if err != nil {
		return err
	}
	out := make([]model.Group, 0, len(gs))
	for _, g := range gs {
		if canSeeGroup(p, g.ID) {
			out = append(out, g)
		}
	}
	WriteJSON(w, http.StatusOK, Items(out))
	return nil
}

func (a *API) getGroup(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if !canSeeGroup(p, id) {
		return NotFound("group not found")
	}
	g, err := a.st.GetGroup(r.Context(), id)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, g)
	return nil
}

type groupInput struct {
	Name        *string  `json:"name"`
	Description *string  `json:"description"`
	ServerIDs   *[]int64 `json:"server_ids"`
	// Rule makes the group dynamic (a Servers search expression); "" turns
	// it back into a fixed group that keeps its current members.
	Rule *string `json:"rule"`
	// HA cluster settings (docs/deployments.md "HA clusters"). The script
	// ids use a pointer to a pointer so the client can clear one with null
	// and leave it alone by omitting it.
	HACluster           *bool   `json:"ha_cluster"`
	Redundancy          *string `json:"redundancy"`
	SettleSeconds       *int    `json:"settle_seconds"`
	DrainScriptID       **int64 `json:"drain_script_id"`
	ValidationScriptID  **int64 `json:"validation_script_id"`
	ResumeScriptID      **int64 `json:"resume_script_id"`
	DefaultCredentialID **int64 `json:"default_credential_id"`
}

func (in groupInput) apply(g *model.Group) error {
	if in.Name != nil {
		g.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		g.Description = *in.Description
	}
	if in.Rule != nil {
		rule := strings.TrimSpace(*in.Rule)
		if rule == "" {
			g.Rule = nil
		} else {
			if err := store.ValidateRule(rule); err != nil {
				return BadRequest("%s", err.Error())
			}
			g.Rule = &rule
		}
	}
	if g.Rule != nil && in.ServerIDs != nil && len(*in.ServerIDs) > 0 {
		return BadRequest("a group with a rule has no member list: remove the rule or the server_ids")
	}
	if in.ServerIDs != nil && g.Rule == nil {
		ids := slices.Clone(*in.ServerIDs)
		for _, id := range ids {
			if id <= 0 {
				return BadRequest("invalid server id %d", id)
			}
		}
		slices.Sort(ids)
		g.ServerIDs = slices.Compact(ids)
	}
	if in.HACluster != nil {
		g.HACluster = *in.HACluster
	}
	if in.Redundancy != nil {
		r, err := model.ParseRedundancy(*in.Redundancy)
		if err != nil {
			return BadRequest("%s", err.Error())
		}
		g.Redundancy = r.Text
	}
	if g.Redundancy == "" {
		g.Redundancy = model.DefaultRedundancy
	}
	if in.SettleSeconds != nil {
		if *in.SettleSeconds < 1 || *in.SettleSeconds > 86400 {
			return BadRequest("settle_seconds must be between 1 and 86400")
		}
		g.SettleSeconds = *in.SettleSeconds
	}
	if g.SettleSeconds <= 0 {
		g.SettleSeconds = 300
	}
	for _, sp := range []struct {
		in  **int64
		dst **int64
	}{
		{in.DrainScriptID, &g.DrainScriptID},
		{in.ValidationScriptID, &g.ValidationScriptID},
		{in.ResumeScriptID, &g.ResumeScriptID},
		{in.DefaultCredentialID, &g.DefaultCredentialID},
	} {
		if sp.in == nil {
			continue
		}
		if *sp.in != nil && **sp.in <= 0 {
			return BadRequest("invalid id")
		}
		*sp.dst = *sp.in
	}
	if g.Name == "" {
		return BadRequest("name is required")
	}
	if g.ServerIDs == nil {
		g.ServerIDs = []int64{}
	}
	return nil
}

func (a *API) createGroup(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in groupInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	var g model.Group
	if err := in.apply(&g); err != nil {
		return err
	}
	created, err := a.st.CreateGroup(r.Context(), g)
	if err != nil {
		return err // ErrConflict on duplicate name
	}
	a.audit(r.Context(), p, "group.create", groupTarget(created.ID), in)
	WriteJSON(w, http.StatusCreated, created)
	return nil
}

func (a *API) updateGroup(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	g, err := a.st.GetGroup(r.Context(), id)
	if err != nil {
		return err
	}
	var in groupInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	if err := in.apply(&g); err != nil {
		return err
	}
	updated, err := a.st.UpdateGroup(r.Context(), g)
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "group.update", groupTarget(id), in)
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.st.DeleteGroup(r.Context(), id); err != nil {
		return err
	}
	a.audit(r.Context(), p, "group.delete", groupTarget(id), nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// listAudit handles GET /audit (global admin).
func (a *API) listAudit(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	q := r.URL.Query()
	f := store.AuditFilter{Actor: q.Get("actor"), Target: q.Get("target"), Cursor: q.Get("cursor")}
	var err error
	if f.Limit, err = queryInt(r, "limit", 100, 1, 1000); err != nil {
		return err
	}
	es, next, err := a.st.ListAudit(r.Context(), f)
	if err != nil {
		return err
	}
	if es == nil {
		es = []model.AuditEntry{}
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": es, "next_cursor": next})
	return nil
}

func groupTarget(id int64) string { return fmt.Sprintf("group:%d", id) }
