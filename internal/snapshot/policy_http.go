package snapshot

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/wilminator/patchwright/internal/store"
)

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }

// serverPolicyResponse is GET /servers/{id}/snapshot-policy: the server's
// own override (null when it inherits) and what applies right now.
type serverPolicyResponse struct {
	Override  *ServerPolicy `json:"override"`
	Effective Effective     `json:"effective"`
}

func (s *Service) getServerPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, err := s.Servers.GetServer(ctx, id); err != nil {
		writeErr(w, err)
		return
	}
	var out serverPolicyResponse
	if sp, err := s.Store.GetServerPolicy(ctx, id); err == nil {
		out.Override = &sp
	} else if !isNotFound(err) {
		writeErr(w, err)
		return
	}
	eff, err := s.EffectivePolicy(ctx, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	out.Effective = eff
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) putServerPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in Policy
	if !decodeBody(w, r, &in) {
		return
	}
	ctx := r.Context()
	if _, err := s.Servers.GetServer(ctx, id); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.validatePolicy(ctx, in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.Store.PutServerPolicy(ctx, ServerPolicy{ServerID: id, Policy: in})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(ctx, "snapshot_policy.update", "server:"+strconv.FormatInt(id, 10), out)
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) deleteServerPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteServerPolicy(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r.Context(), "snapshot_policy.delete", "server:"+strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) getGroupPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.Store.GetGroupPolicy(r.Context(), id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Service) putGroupPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in Policy
	if !decodeBody(w, r, &in) {
		return
	}
	ctx := r.Context()
	if err := s.validatePolicy(ctx, in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := s.Store.PutGroupPolicy(ctx, GroupPolicy{GroupID: id, Policy: in})
	if err != nil {
		writeErr(w, err) // unknown group: foreign key -> mapErr
		return
	}
	s.audit(ctx, "snapshot_policy.update", "group:"+strconv.FormatInt(id, 10), out)
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) deleteGroupPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteGroupPolicy(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	s.audit(r.Context(), "snapshot_policy.delete", "group:"+strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}
