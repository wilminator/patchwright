package api

import (
	"net/http"
	"strings"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/search"
	"github.com/wilminator/patchwright/internal/store"
)

// Saved searches are shared names for Servers search expressions. They hold
// no server data, so anyone who can sign in may list, add and remove them.

func (a *API) listSavedSearches(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	out, err := a.st.ListSavedSearches(r.Context())
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, Items(out))
	return nil
}

func (a *API) createSavedSearch(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in struct {
		Name  string `json:"name"`
		Query string `json:"query"`
	}
	if err := DecodeJSON(w, r, &in); err != nil {
		return err
	}
	in.Name, in.Query = strings.TrimSpace(in.Name), strings.TrimSpace(in.Query)
	if in.Name == "" || in.Query == "" {
		return BadRequest("name and query are required")
	}
	if len(in.Name) > 100 {
		return BadRequest("name is longer than 100 characters")
	}
	if _, err := search.Parse(in.Query); err != nil {
		return BadRequest("%s", err.Error())
	}
	s, err := a.st.CreateSavedSearch(r.Context(), store.SavedSearch{Name: in.Name, Query: in.Query, CreatedBy: p.Username})
	if err != nil {
		return err // ErrConflict on a duplicate name
	}
	a.audit(r.Context(), p, "search.create", "saved-search:"+s.Name, in)
	WriteJSON(w, http.StatusCreated, s)
	return nil
}

func (a *API) deleteSavedSearch(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.st.DeleteSavedSearch(r.Context(), id); err != nil {
		return err
	}
	a.audit(r.Context(), p, "search.delete", "saved-search", map[string]int64{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
