package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcStateCookie = "pw_oidc"
	oidcStateTTL    = 10 * time.Minute
)

// oidcProvider implements the OpenID Connect authorization code flow with
// PKCE (RFC 7636).
//
// The moving parts, in order:
//  1. BeginLogin makes a random state, nonce and PKCE verifier, stores them
//     in an encrypted short-lived cookie, and redirects to the IdP.
//  2. The IdP redirects back with ?code=&state=. The state must equal the
//     one in our cookie: this proves the callback belongs to a login this
//     browser started (login CSRF protection).
//  3. We exchange the code for tokens, sending the PKCE verifier, so a
//     stolen code is useless without it.
//  4. We verify the ID token's signature, issuer, audience and expiry
//     (go-oidc does this) and check its nonce equals ours, which stops
//     replay of an old ID token.
type oidcProvider struct {
	cfg OIDCConfig
	svc *Service

	mu       sync.Mutex // guards lazy discovery
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

func newOIDCProvider(cfg OIDCConfig, svc *Service) (*oidcProvider, error) {
	if cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("auth: oidc needs client_id and redirect_url")
	}
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "groups"
	}
	if cfg.DisplayName == "" {
		cfg.DisplayName = "SSO"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	hasOpenID := false
	for _, s := range cfg.Scopes {
		hasOpenID = hasOpenID || s == oidc.ScopeOpenID
	}
	if !hasOpenID {
		cfg.Scopes = append([]string{oidc.ScopeOpenID}, cfg.Scopes...)
	}
	return &oidcProvider{cfg: cfg, svc: svc}, nil
}

func (p *oidcProvider) Name() string        { return "oidc" }
func (p *oidcProvider) DisplayName() string { return p.cfg.DisplayName }

// discover fetches /.well-known/openid-configuration once and caches the
// result. Failures are not cached, so a login retried after the IdP comes
// back up just works.
func (p *oidcProvider) discover(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return nil
	}
	// Detach from the request's cancellation: go-oidc keeps using this
	// context's HTTP client to refresh signing keys later on.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	prov, err := oidc.NewProvider(ctx, p.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("oidc discovery: %w", err)
	}
	p.provider = prov
	p.verifier = prov.Verifier(&oidc.Config{ClientID: p.cfg.ClientID})
	p.oauth = &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		Endpoint:     prov.Endpoint(),
		RedirectURL:  p.cfg.RedirectURL,
		Scopes:       p.cfg.Scopes,
	}
	return nil
}

// oidcState is what we remember between BeginLogin and the callback.
type oidcState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r"`
	Expires  int64  `json:"e"`
}

func (p *oidcProvider) BeginLogin(w http.ResponseWriter, r *http.Request, returnTo string) error {
	if err := p.discover(r.Context()); err != nil {
		return err
	}
	st := oidcState{
		State:    randomToken(24),
		Nonce:    randomToken(24),
		Verifier: oauth2.GenerateVerifier(),
		ReturnTo: returnTo,
		Expires:  p.svc.now().Add(oidcStateTTL).Unix(),
	}
	val, err := p.svc.sealCookie(st)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: val, Path: "/api/v1/auth/" + p.Name(),
		MaxAge: int(oidcStateTTL.Seconds()), HttpOnly: true, Secure: p.svc.cfg.CookieSecure,
		// Lax (not Strict): the IdP's redirect back is a top-level
		// cross-site GET navigation, and Lax still sends the cookie there.
		SameSite: http.SameSiteLaxMode,
	})
	url := p.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier))
	http.Redirect(w, r, url, http.StatusFound)
	return nil
}

func (p *oidcProvider) CompleteLogin(w http.ResponseWriter, r *http.Request) (Identity, string, error) {
	ctx := r.Context()
	c, err := r.Cookie(oidcStateCookie)
	if err != nil {
		return Identity{}, "", errors.New("missing login state cookie (expired or started in another browser)")
	}
	// The state cookie is single use: clear it whatever happens next.
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: "", Path: "/api/v1/auth/" + p.Name(), MaxAge: -1,
		HttpOnly: true, Secure: p.svc.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	var st oidcState
	if err := p.svc.openCookie(c.Value, &st); err != nil {
		return Identity{}, "", errors.New("invalid login state cookie")
	}
	if p.svc.now().Unix() > st.Expires {
		return Identity{}, "", errors.New("login took too long, please retry")
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 {
		return Identity{}, "", errors.New("state mismatch")
	}
	if e := q.Get("error"); e != "" {
		return Identity{}, st.ReturnTo, fmt.Errorf("identity provider returned %q: %s", e, q.Get("error_description"))
	}
	if err := p.discover(ctx); err != nil {
		return Identity{}, "", err
	}
	tok, err := p.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return Identity{}, "", fmt.Errorf("code exchange: %w", err)
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		return Identity{}, "", errors.New("token response has no id_token")
	}
	idt, err := p.verifier.Verify(ctx, rawID)
	if err != nil {
		return Identity{}, "", fmt.Errorf("verify id_token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
		return Identity{}, "", errors.New("nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, "", fmt.Errorf("decode claims: %w", err)
	}
	values, found := claimValues(claims, p.cfg.RoleClaim)
	if !found {
		// Some IdPs (e.g. Okta by default) leave groups out of the ID
		// token but include them in the UserInfo response.
		if ui, err := p.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
			var uic map[string]any
			if ui.Claims(&uic) == nil {
				values, _ = claimValues(uic, p.cfg.RoleClaim)
			}
		}
	}
	return identityFromClaims(idt.Subject, claims, values), st.ReturnTo, nil
}

func identityFromClaims(sub string, claims map[string]any, values []string) Identity {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	id := Identity{
		Subject:     sub,
		Username:    str("preferred_username"),
		DisplayName: str("name"),
		Email:       str("email"),
		ClaimValues: values,
	}
	if id.Username == "" {
		id.Username = id.Email
	}
	if id.DisplayName == "" {
		id.DisplayName = id.Username
	}
	return id
}

// claimValues reads the role claim as a list of strings. The claim may be
// a single string or an array; path may use dots to reach nested objects
// (Keycloak puts roles at "realm_access.roles"). A key that literally
// contains dots (Auth0-style "https://example.com/roles") is tried first.
// found reports whether the claim existed at all.
func claimValues(claims map[string]any, path string) (values []string, found bool) {
	v, ok := claims[path]
	if !ok {
		var cur any = claims
		for _, part := range strings.Split(path, ".") {
			m, isMap := cur.(map[string]any)
			if !isMap {
				return nil, false
			}
			if cur, ok = m[part]; !ok {
				return nil, false
			}
		}
		v = cur
	}
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil, true
		}
		return []string{t}, true
	case []any:
		for _, e := range t {
			switch e := e.(type) {
			case string:
				values = append(values, e)
			case float64, bool:
				values = append(values, fmt.Sprint(e))
			}
		}
		return values, true
	case []string:
		return t, true
	case float64, bool:
		return []string{fmt.Sprint(t)}, true
	}
	return nil, true
}

// sealCookie JSON-encodes v and encrypts it with AES-GCM so the browser
// can carry our login state without being able to read or alter it.
func (s *Service) sealCookie(v any) (string, error) {
	pt, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.cookieKey.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.cookieKey.Seal(nonce, nonce, pt, []byte(oidcStateCookie))), nil
}

func (s *Service) openCookie(val string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(val)
	if err != nil || len(raw) < s.cookieKey.NonceSize() {
		return errors.New("bad cookie")
	}
	ns := s.cookieKey.NonceSize()
	pt, err := s.cookieKey.Open(nil, raw[:ns], raw[ns:], []byte(oidcStateCookie))
	if err != nil {
		return err
	}
	return json.Unmarshal(pt, v)
}
