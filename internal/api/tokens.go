package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// APITokenPrefix starts every API token, so secret scanners and the auth
// middleware can recognise one.
const APITokenPrefix = "pwt_"

var knownScopes = []string{model.ScopeBundlesRead}

func (a *API) listTokens(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	ts, err := a.st.ListAPITokens(r.Context(), p.UserID)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, map[string]any{"items": ts})
	return nil
}

type createTokenReq struct {
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	ExpiryDays int      `json:"expiry_days"`
}

// createToken handles POST /api-tokens. The secret is in the response and
// nowhere else, ever. A token acts as its owner (same role scopes) but only
// for the listed scopes. It cannot be created with a token.
func (a *API) createToken(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if auth.IsTokenAuth(r.Context()) {
		return &Error{http.StatusForbidden, "forbidden", "API tokens cannot create API tokens"}
	}
	var in createTokenReq
	if err := decode(w, r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return BadRequest("name is required (at most 100 characters)")
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{model.ScopeBundlesRead}
	}
	for _, s := range in.Scopes {
		if !slices.Contains(knownScopes, s) {
			return BadRequest("unknown scope %q (known: %s)", s, strings.Join(knownScopes, ", "))
		}
	}
	if in.ExpiryDays == 0 {
		in.ExpiryDays = 90
	}
	if in.ExpiryDays < 1 || in.ExpiryDays > 365 {
		return BadRequest("expiry_days must be between 1 and 365")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	secret := APITokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	t, err := a.st.CreateAPIToken(r.Context(), model.APIToken{
		UserID: p.UserID, Name: in.Name, LastChars: secret[len(secret)-4:], Scopes: in.Scopes,
		ExpiresAt: time.Now().Add(time.Duration(in.ExpiryDays) * 24 * time.Hour),
	}, auth.HashToken(secret))
	if err != nil {
		return err
	}
	a.audit(r.Context(), p, "api_token.create", "api_token:"+t.Name, map[string]any{"scopes": t.Scopes, "expires_at": t.ExpiresAt})
	t.Token = secret
	WriteJSON(w, http.StatusCreated, t)
	return nil
}

func (a *API) deleteToken(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	if auth.IsTokenAuth(r.Context()) {
		return &Error{http.StatusForbidden, "forbidden", "API tokens cannot revoke API tokens"}
	}
	id, err := PathID(r, "id")
	if err != nil {
		return err
	}
	if err := a.st.DeleteAPIToken(r.Context(), p.UserID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return NotFound("token not found")
		}
		return err
	}
	a.audit(r.Context(), p, "api_token.delete", "api_token_id:"+r.PathValue("id"), nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
