package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport/ssh"
)

// SSH host key management (docs/maintenance/ssh-host-keys.md, decisions.md #10, #31).
//
// A job never trusts a changed key: it fails, and the key it saw is saved
// on the server as host_key_presented (+ the IP it came from). These
// handlers are the only ways to change a pin, each admin-only on that
// server, and each audited with the old and new fingerprint and IP.

type hostKeyAcceptInput struct {
	// Fingerprint to pin. Either the presented one from the server record,
	// or one an admin read on the host (planned rotation, pre-pinning).
	// "ssh-keygen -lf" output is accepted as is.
	Fingerprint string `json:"fingerprint"`
	// Previous is the pin the caller saw ("" for none). If the pin has
	// changed since, the request fails with 409 instead of overwriting a
	// decision the caller never saw. Omit (null) to skip the check.
	Previous *string `json:"previous"`
}

// acceptHostKey handles POST /servers/{id}/host-key/accept.
func (a *API) acceptHostKey(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	s, err := a.serverFor(r.Context(), p, id, model.RoleAdmin)
	if err != nil {
		return err
	}
	var in hostKeyAcceptInput
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	previous := s.HostKeyFingerprint
	if in.Previous != nil {
		previous = strings.TrimSpace(*in.Previous)
	}
	updated, err := a.pinHostKey(r.Context(), p, s, previous, in.Fingerprint)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

// resetHostKey handles DELETE /servers/{id}/host-key: forget the pin so
// the next connection trusts whatever key it sees (TOFU again). Prefer
// accept with the verified fingerprint; this exists for rebuilt hosts
// whose new fingerprint nobody can read in advance.
func (a *API) resetHostKey(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	s, err := a.serverFor(r.Context(), p, id, model.RoleAdmin)
	if err != nil {
		return err
	}
	updated, err := a.clearHostKey(r.Context(), p, s)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

// pinHostKey validates fp and pins it if the current pin is still
// previous. The IP is known only when fp is the key the server actually
// presented; a fingerprint typed in by an admin has no IP until a
// mismatch or a reset records one.
func (a *API) pinHostKey(ctx context.Context, p auth.Principal, s model.Server, previous, raw string) (model.Server, error) {
	fp, err := ssh.NormalizeFingerprint(raw)
	if err != nil {
		return model.Server{}, BadRequest("fingerprint: %v", err)
	}
	ip, source := "", "manual"
	if s.HostKeyPresented != "" && fp == s.HostKeyPresented {
		ip, source = s.HostKeyPresentedIP, "presented"
	}
	if err := a.st.ReplaceHostKeyFingerprint(ctx, s.ID, previous, fp, ip); err != nil {
		return model.Server{}, err
	}
	a.audit(ctx, p, "server.host_key_accept", serverTarget(s.ID), map[string]any{
		"address":     s.Address,
		"previous":    s.HostKeyFingerprint,
		"previous_ip": s.HostKeyIP,
		"fingerprint": fp,
		"ip":          ip,
		"source":      source, // presented by the server, or typed in by the admin
		"ip_changed":  s.HostKeyIP != "" && ip != "" && s.HostKeyIP != ip,
	})
	return a.st.GetServer(ctx, s.ID)
}

func (a *API) clearHostKey(ctx context.Context, p auth.Principal, s model.Server) (model.Server, error) {
	if err := a.st.SetHostKeyFingerprint(ctx, s.ID, "", ""); err != nil {
		return model.Server{}, err
	}
	a.audit(ctx, p, "server.host_key_reset", serverTarget(s.ID), map[string]any{
		"address":      s.Address,
		"previous":     s.HostKeyFingerprint,
		"previous_ip":  s.HostKeyIP,
		"presented":    s.HostKeyPresented,
		"presented_ip": s.HostKeyPresentedIP,
	})
	return a.st.GetServer(ctx, s.ID)
}
