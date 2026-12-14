package auth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Command-line logins (RFC 8628 device authorization, in Patchwright's own
// JSON shapes). A tool asks for a code, the person approves it in the
// browser through the normal login (SSO included), and the tool receives a
// short-lived access token and a renewable refresh token. The tokens act as
// that person with their full roles: there are no scopes.
const (
	accessPrefix  = "pwu_" // access token
	refreshPrefix = "pwr_" // refresh token
	devicePrefix  = "pwd_" // the secret a tool polls with

	defaultAccessTTL   = 15 * time.Minute
	defaultRefreshTTL  = 30 * 24 * time.Hour // slides with every refresh
	defaultAbsoluteTTL = 90 * 24 * time.Hour // never extended
	deviceCodeTTL      = 10 * time.Minute
	devicePollInterval = 5 * time.Second
)

// userCodeAlphabet has no vowels or look-alike characters, so a code can be
// read aloud and typed without mistakes or accidental words.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

func newUserCode() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var sb strings.Builder
	for i, x := range b {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(userCodeAlphabet[int(x)%len(userCodeAlphabet)])
	}
	return sb.String()
}

func normalizeUserCode(s string) string {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(s) != 8 {
		return ""
	}
	return s[:4] + "-" + s[4:]
}

func (s *Service) ttl(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

func (s *Service) baseURL(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || s.cfg.CookieSecure {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Service) deviceRoutes(mux *http.ServeMux, p string) {
	mux.HandleFunc("POST "+p+"/auth/device/code", s.handleDeviceCode)
	mux.HandleFunc("POST "+p+"/auth/device/token", s.handleDeviceToken)
	mux.Handle("GET "+p+"/auth/device/{code}", browserLogin(http.HandlerFunc(s.handleDeviceLookup)))
	mux.Handle("POST "+p+"/auth/device/approve", browserLogin(http.HandlerFunc(s.handleDeviceApprove)))
	mux.HandleFunc("POST "+p+"/auth/token/refresh", s.handleRefresh)
	mux.HandleFunc("POST "+p+"/auth/token/revoke", s.handleRevoke)
	mux.Handle("GET "+p+"/auth/sessions", authenticated(http.HandlerFunc(s.handleListSessions)))
	mux.Handle("DELETE "+p+"/auth/sessions/{id}", authenticated(http.HandlerFunc(s.handleDeleteSession)))
}

// browserLogin admits only a person signed in with the browser cookie: a
// token (a stolen one included) cannot approve another command-line login.
func browserLogin(h http.Handler) http.Handler {
	return authenticated(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsBearerAuth(r.Context()) {
			WriteError(w, http.StatusForbidden, "forbidden", "approve command-line logins in the browser, signed in with your account")
			return
		}
		h.ServeHTTP(w, r)
	}))
}

func oauthError(w http.ResponseWriter, code, msg string) {
	WriteError(w, http.StatusBadRequest, code, msg)
}

func (s *Service) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ClientName string `json:"client_name"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.ClientName = strings.TrimSpace(in.ClientName)
	if in.ClientName == "" {
		in.ClientName = "command-line tool"
	}
	if len(in.ClientName) > 100 {
		WriteError(w, http.StatusBadRequest, "bad_request", "client_name is at most 100 characters")
		return
	}
	// Anyone can ask for a code, so count asks per address.
	key := limiterKey("device-code", clientIP(r))
	if !s.deviceLimiter.Allowed(key) {
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many login requests, try again later")
		return
	}
	s.deviceLimiter.Fail(key)

	secret := devicePrefix + randomToken(32)
	var d model.DeviceCode
	var err error
	for range 5 { // a user-code clash is possible in theory
		d, err = s.store.CreateDeviceCode(r.Context(), model.DeviceCode{
			DeviceHash: HashKey(secret), UserCode: newUserCode(), ClientName: in.ClientName,
			ExpiresAt: s.now().Add(deviceCodeTTL),
		})
		if !errors.Is(err, store.ErrConflict) {
			break
		}
	}
	if err != nil {
		s.storeError(w, err)
		return
	}
	base := s.baseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":               secret,
		"user_code":                 d.UserCode,
		"verification_uri":          base + "/device",
		"verification_uri_complete": base + "/device?code=" + d.UserCode,
		"expires_in":                int(deviceCodeTTL.Seconds()),
		"interval":                  int(devicePollInterval.Seconds()),
	})
}

type tokenPair struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	TokenType        string    `json:"token_type"`
	ExpiresIn        int       `json:"expires_in"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	SessionID        int64     `json:"session_id"`
}

func (s *Service) newPair() (access, refresh string) {
	return accessPrefix + randomToken(32), refreshPrefix + randomToken(32)
}

func (s *Service) pairResponse(sess model.CLISession, access, refresh string) tokenPair {
	return tokenPair{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int(time.Until(sess.AccessExpiresAt).Round(time.Second).Seconds()), RefreshExpiresAt: sess.RefreshExpiresAt, SessionID: sess.ID,
	}
}

func (s *Service) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceCode string `json:"device_code"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	now := s.now()
	d, err := s.store.PollDeviceCode(ctx, HashKey(in.DeviceCode), now)
	if errors.Is(err, store.ErrNotFound) {
		oauthError(w, "expired_token", "unknown or expired device code: start the login again")
		return
	}
	if err != nil {
		s.storeError(w, err)
		return
	}
	if !d.ExpiresAt.After(now) {
		_ = s.store.DeleteDeviceCode(ctx, d.ID)
		oauthError(w, "expired_token", "the login code expired: start the login again")
		return
	}
	switch d.Status {
	case "denied":
		_ = s.store.DeleteDeviceCode(ctx, d.ID)
		oauthError(w, "access_denied", "the login was denied in the browser")
		return
	case "approved":
		// handled below
	default:
		if d.LastPollAt != nil && now.Sub(*d.LastPollAt) < devicePollInterval-time.Second {
			oauthError(w, "slow_down", fmt.Sprintf("poll no more often than every %d seconds", int(devicePollInterval.Seconds())))
			return
		}
		oauthError(w, "authorization_pending", "waiting for the login to be approved in the browser")
		return
	}
	if d.UserID == nil {
		oauthError(w, "access_denied", "the login has no user")
		return
	}
	u, err := s.store.GetUser(ctx, *d.UserID)
	if err != nil || u.Disabled {
		oauthError(w, "access_denied", "the user cannot log in")
		return
	}
	access, refresh := s.newPair()
	sess, err := s.store.CreateCLISession(ctx, model.CLISession{
		UserID: u.ID, ClientName: d.ClientName,
		AccessExpiresAt:   now.Add(s.ttl(s.cfg.AccessTTL, defaultAccessTTL)),
		RefreshExpiresAt:  now.Add(s.ttl(s.cfg.RefreshTTL, defaultRefreshTTL)),
		AbsoluteExpiresAt: now.Add(s.ttl(s.cfg.AbsoluteTTL, defaultAbsoluteTTL)),
	}, HashKey(access), HashKey(refresh))
	if err != nil {
		s.storeError(w, err)
		return
	}
	_ = s.store.DeleteDeviceCode(ctx, d.ID) // the code works once
	s.audit(ctx, u.Username, "auth.cli_login", fmt.Sprintf("cli_session:%d", sess.ID), map[string]string{"client": d.ClientName, "ip": clientIP(r)})
	writeJSON(w, http.StatusOK, s.pairResponse(sess, access, refresh))
}

func (s *Service) handleDeviceLookup(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	code := normalizeUserCode(r.PathValue("code"))
	if code == "" || !s.deviceLimiter2.Allowed(limiterKey("approve", p.Username)) {
		WriteError(w, http.StatusNotFound, "not_found", "unknown or expired code")
		return
	}
	d, err := s.store.LookupDeviceCode(r.Context(), code)
	if err != nil || d.Status != "pending" || !d.ExpiresAt.After(s.now()) {
		s.deviceLimiter2.Fail(limiterKey("approve", p.Username))
		WriteError(w, http.StatusNotFound, "not_found", "unknown or expired code")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client_name": d.ClientName, "user_code": d.UserCode, "expires_at": d.ExpiresAt})
}

func (s *Service) handleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserCode string `json:"user_code"`
		Approve  bool   `json:"approve"`
	}
	if !decode(w, r, &in) {
		return
	}
	p, _ := FromContext(r.Context())
	key := limiterKey("approve", p.Username)
	code := normalizeUserCode(in.UserCode)
	if code == "" || !s.deviceLimiter2.Allowed(key) {
		WriteError(w, http.StatusNotFound, "not_found", "unknown or expired code")
		return
	}
	d, err := s.store.ResolveDeviceCode(r.Context(), code, p.UserID, in.Approve)
	if errors.Is(err, store.ErrNotFound) {
		s.deviceLimiter2.Fail(key)
		WriteError(w, http.StatusNotFound, "not_found", "unknown or expired code")
		return
	}
	if err != nil {
		s.storeError(w, err)
		return
	}
	action := "auth.cli_denied"
	if in.Approve {
		action = "auth.cli_approved"
	}
	s.audit(r.Context(), p.Username, action, "", map[string]string{"client": d.ClientName})
	writeJSON(w, http.StatusOK, map[string]any{"client_name": d.ClientName, "approved": in.Approve})
}

func (s *Service) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	if !strings.HasPrefix(in.RefreshToken, refreshPrefix) {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired refresh token")
		return
	}
	now := s.now()
	access, refresh := s.newPair()
	sess, err := s.store.RotateCLISession(ctx, HashKey(in.RefreshToken), HashKey(access), HashKey(refresh),
		now.Add(s.ttl(s.cfg.AccessTTL, defaultAccessTTL)), now.Add(s.ttl(s.cfg.RefreshTTL, defaultRefreshTTL)))
	if errors.Is(err, store.ErrTokenReuse) {
		s.audit(ctx, "", "auth.cli_token_reuse", "", map[string]string{"ip": clientIP(r)})
		WriteError(w, http.StatusUnauthorized, "unauthorized", "this refresh token was already used: the login was ended, sign in again")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired refresh token")
		return
	}
	if err != nil {
		s.storeError(w, err)
		return
	}
	// Roles are read from the database on every request. A disabled user
	// loses the login here at the latest.
	if u, err := s.store.GetUser(ctx, sess.UserID); err != nil || u.Disabled {
		_ = s.store.DeleteCLISession(ctx, sess.UserID, sess.ID)
		WriteError(w, http.StatusUnauthorized, "unauthorized", "the user cannot log in")
		return
	}
	writeJSON(w, http.StatusOK, s.pairResponse(sess, access, refresh))
}

func (s *Service) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.store.DeleteCLISessionByRefresh(r.Context(), HashKey(in.RefreshToken)); err != nil {
		s.storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	list, err := s.store.ListCLISessions(r.Context(), p.UserID)
	if err != nil {
		s.storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Service) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		WriteError(w, http.StatusBadRequest, "bad_request", "bad session id")
		return
	}
	p, _ := FromContext(r.Context())
	if err := s.store.DeleteCLISession(r.Context(), p.UserID, id); err != nil {
		s.storeError(w, err)
		return
	}
	s.audit(r.Context(), p.Username, "auth.cli_session_revoked", fmt.Sprintf("cli_session:%d", id), nil)
	w.WriteHeader(http.StatusNoContent)
}
