package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/search"
	"github.com/wilminator/patchwright/internal/store"
	"github.com/wilminator/patchwright/internal/transport/ssh"
)

func (a *API) listServers(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	q := r.URL.Query()
	f := store.ServerFilter{Query: q.Get("q"), OSFamily: q.Get("os_family")}
	var err error
	if _, err = search.Parse(f.Query); err != nil {
		return BadRequest("%s", strings.TrimPrefix(err.Error(), "search: "))
	}
	if f.RebootRequired, err = queryBool(r, "reboot_required"); err != nil {
		return err
	}
	if f.HasUpdates, err = queryBool(r, "has_updates"); err != nil {
		return err
	}
	groups, all := scopeGroups(p, model.RoleViewer)
	if !all {
		if len(groups) == 0 {
			WriteJSON(w, http.StatusOK, Items([]model.Server(nil)))
			return nil
		}
		f.GroupIDs = groups
	}
	srvs, err := a.st.ListServers(r.Context(), f)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, Items(srvs))
	return nil
}

func (a *API) getServer(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	s, err := a.serverFor(r.Context(), p, id, model.RoleViewer)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, s)
	return nil
}

// serverInput is the body of POST and PATCH /servers. Pointer fields tell
// PATCH which fields were sent. Group membership is not editable here; it
// is managed through /groups so that only global admins can move servers
// between RBAC scopes.
type serverInput struct {
	Name               *string    `json:"name"`
	Address            *string    `json:"address"`
	Port               *int       `json:"port"`
	Transports         *[]string  `json:"transports"`
	CredentialID       optionalID `json:"credential_id"`
	WinRMHTTPS         *bool      `json:"winrm_https"`
	WinRMInsecure      *bool      `json:"winrm_insecure"`
	Tags               *[]string  `json:"tags"`
	HostKeyFingerprint *string    `json:"host_key_fingerprint,omitempty"` // PATCH only; "" resets the TOFU pin (same as DELETE .../host-key), a value pins it (same as .../host-key/accept)
}

// apply copies the sent fields onto s.
func (in serverInput) apply(s *model.Server) {
	if in.Name != nil {
		s.Name = strings.TrimSpace(*in.Name)
	}
	if in.Address != nil {
		s.Address = strings.TrimSpace(*in.Address)
	}
	if in.Port != nil {
		s.Port = *in.Port
	}
	if in.Transports != nil {
		s.Transports = *in.Transports
	}
	if in.CredentialID.Set {
		s.CredentialID = in.CredentialID.Value
	}
	if in.WinRMHTTPS != nil {
		s.WinRMHTTPS = *in.WinRMHTTPS
	}
	if in.WinRMInsecure != nil {
		s.WinRMInsecure = *in.WinRMInsecure
	}
	if in.Tags != nil {
		s.Tags = *in.Tags
	}
	// HostKeyFingerprint is not copied: updateServer routes it through
	// pinHostKey / clearHostKey so it is validated and audited the same
	// way as the dedicated endpoints.
}

var validTransports = []string{"ssh", "winrm", "rpc", "agent"}

func (a *API) validateServer(ctx context.Context, s *model.Server) error {
	if s.Name == "" {
		return BadRequest("name is required")
	}
	if s.Address == "" && !slices.Equal(s.Transports, []string{"agent"}) {
		return BadRequest("address is required")
	}
	if s.Port < 0 || s.Port > 65535 {
		return BadRequest("port must be 0-65535")
	}
	if len(s.Transports) == 0 {
		s.Transports = []string{"ssh"}
	}
	seen := map[string]bool{}
	for _, t := range s.Transports {
		if !slices.Contains(validTransports, t) {
			return BadRequest("unknown transport %q (want ssh, winrm, rpc or agent)", t)
		}
		if seen[t] {
			return BadRequest("transport %q listed twice", t)
		}
		seen[t] = true
	}
	if s.Tags == nil {
		s.Tags = []string{}
	}
	if s.CredentialID != nil {
		if _, err := a.st.GetCredential(ctx, *s.CredentialID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return BadRequest("credential %d does not exist", *s.CredentialID)
			}
			return err
		}
	}
	return nil
}

func (a *API) createServer(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in serverInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	if in.HostKeyFingerprint != nil {
		return BadRequest("host_key_fingerprint can only be changed with PATCH")
	}
	// WinRM defaults to HTTPS (docs/decisions.md #11): an omitted
	// winrm_https must not silently mean plain HTTP.
	s := model.Server{WinRMHTTPS: true}
	in.apply(&s)
	if err := a.validateServer(r.Context(), &s); err != nil {
		return err
	}
	created, err := a.st.CreateServer(r.Context(), s)
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "server.create", serverTarget(created.ID), map[string]any{"name": created.Name, "address": created.Address})
	WriteJSON(w, http.StatusCreated, created)
	return nil
}

func (a *API) updateServer(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	s, err := a.serverFor(r.Context(), p, id, model.RoleAdmin)
	if err != nil {
		return err
	}
	var in serverInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	before := s
	in.apply(&s)
	// Where Patchwright connects, over which protocol and with which
	// credential decide where a stored password is sent. A group admin may
	// not change them: otherwise they could point a server in their group at
	// a machine they control and collect the credential (including a group's
	// default credential) when the next job runs. Only a global admin can.
	if !p.Has(model.RoleAdmin) && connectionChanged(before, s) {
		return Forbidden("changing a server's address, port, transports, credential or TLS checking requires the global admin role")
	}
	if err := a.validateServer(r.Context(), &s); err != nil {
		return err
	}
	var newPin string
	if in.HostKeyFingerprint != nil && strings.TrimSpace(*in.HostKeyFingerprint) != "" {
		// Validate before writing anything, so a bad fingerprint does not
		// leave the other fields half-applied.
		if newPin, err = ssh.NormalizeFingerprint(*in.HostKeyFingerprint); err != nil {
			return BadRequest("host_key_fingerprint: %v", err)
		}
	}
	updated, err := a.st.UpdateServer(r.Context(), s)
	if err != nil {
		return err
	}
	fpSent := in.HostKeyFingerprint
	in.HostKeyFingerprint = nil // audited separately below, with old and new values
	a.audit(r.Context(), p, "server.update", serverTarget(id), in)
	switch {
	case fpSent == nil:
	case newPin == "":
		if updated, err = a.clearHostKey(r.Context(), p, before); err != nil {
			return err
		}
	case newPin != before.HostKeyFingerprint:
		if updated, err = a.pinHostKey(r.Context(), p, before, before.HostKeyFingerprint, newPin); err != nil {
			return err
		}
	}
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

// connectionChanged reports whether an edit touches a field that decides
// where credentials are sent.
func connectionChanged(before, after model.Server) bool {
	sameCred := (before.CredentialID == nil) == (after.CredentialID == nil) &&
		(before.CredentialID == nil || *before.CredentialID == *after.CredentialID)
	return before.Address != after.Address || before.Port != after.Port ||
		!slices.Equal(before.Transports, after.Transports) || !sameCred ||
		before.WinRMHTTPS != after.WinRMHTTPS || before.WinRMInsecure != after.WinRMInsecure
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	s, err := a.serverFor(r.Context(), p, id, model.RoleAdmin)
	if err != nil {
		return err
	}
	if err := a.st.DeleteServer(r.Context(), id); err != nil {
		return err
	}
	a.audit(r.Context(), p, "server.delete", serverTarget(id), map[string]any{"name": s.Name})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listPackages(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := a.serverFor(r.Context(), p, id, model.RoleViewer); err != nil {
		return err
	}
	pkgs, err := a.st.ListPackages(r.Context(), id, r.URL.Query().Get("q"))
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, Items(pkgs))
	return nil
}

func (a *API) listUpdates(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := a.serverFor(r.Context(), p, id, model.RoleViewer); err != nil {
		return err
	}
	ups, err := a.st.ListUpdates(r.Context(), id)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, Items(ups))
	return nil
}

// jobOnServer handles POST /servers/{id}/scan|install|reboot. Install takes
// an optional InstallParams body; scan and reboot take none.
func (a *API) jobOnServer(kind model.JobKind) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
		id, err := PathID(r, "id")
		if err != nil {
			return err
		}
		if _, err := a.serverFor(r.Context(), p, id, model.RoleOperator); err != nil {
			return err
		}
		var params any
		if kind == model.JobInstall {
			var ip model.InstallParams
			if err := decodeOptional(w, r, &ip); err != nil {
				return err
			}
			if ip.SecurityOnly && len(ip.Packages) > 0 {
				return BadRequest("use either packages or security_only, not both")
			}
			params = ip
		}
		j, err := a.enqueue(r.Context(), p, kind, id, params)
		if err != nil {
			return err
		}
		WriteJSON(w, http.StatusAccepted, j)
		return nil
	}
}

func (a *API) enqueue(ctx context.Context, p auth.Principal, kind model.JobKind, serverID int64, params any) (model.Job, error) {
	raw := json.RawMessage("{}")
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return model.Job{}, err
		}
		raw = b
	}
	j, err := a.jobs.Enqueue(ctx, model.Job{Kind: kind, ServerID: serverID, Params: raw, RequestedBy: p.Username})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return model.Job{}, &Error{http.StatusConflict, "conflict", "server already has a queued or running job that changes it"}
		}
		return model.Job{}, err
	}
	a.audit(ctx, p, "job."+string(kind), serverTarget(serverID), map[string]any{"job_id": j.ID, "params": raw})
	return j, nil
}

// bulkScan handles POST /servers/scan. An empty server_ids means every
// server the caller may scan. Access is checked for all ids before any job
// is created, so a forbidden id fails the whole request cleanly.
func (a *API) bulkScan(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in struct {
		ServerIDs []int64 `json:"server_ids"`
	}
	if err := decodeOptional(w, r, &in); err != nil {
		return err
	}
	ids := in.ServerIDs
	if len(ids) == 0 {
		f := store.ServerFilter{}
		groups, all := scopeGroups(p, model.RoleOperator)
		if !all {
			f.GroupIDs = groups
		}
		if all || len(groups) > 0 {
			srvs, err := a.st.ListServers(r.Context(), f)
			if err != nil {
				return err
			}
			for _, s := range srvs {
				ids = append(ids, s.ID)
			}
		}
	} else {
		slices.Sort(ids)
		ids = slices.Compact(ids)
		for _, id := range ids {
			if _, err := a.serverFor(r.Context(), p, id, model.RoleOperator); err != nil {
				return fmt.Errorf("server %d: %w", id, err)
			}
		}
	}
	jobs := make([]model.Job, 0, len(ids))
	for _, id := range ids {
		j, err := a.enqueue(r.Context(), p, model.JobScan, id, nil)
		if err != nil {
			return err
		}
		jobs = append(jobs, j)
	}
	WriteJSON(w, http.StatusAccepted, Items(jobs))
	return nil
}

func serverTarget(id int64) string { return fmt.Sprintf("server:%d", id) }
