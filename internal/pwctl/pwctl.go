// Package pwctl is the client side of command-line logins: the device-code
// login against Patchwright, token renewal and a private file for the
// refresh token. cmd/pwctl is the command that uses it.
package pwctl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client talks to the auth endpoints of one Patchwright.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	// Sleep waits between polls; tests replace it.
	Sleep func(time.Duration)
}

// NewClient builds a client. caFile adds a trusted CA (PEM); insecure skips
// certificate checks (lab use only).
func NewClient(baseURL, caFile string, insecure bool) (*Client, error) {
	tc := &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec // opt-in flag for labs
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", caFile)
		}
		tc.RootCAs = pool
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"), Sleep: time.Sleep,
		HTTP: &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: tc}},
	}, nil
}

// Tokens is what a login or a refresh returns.
type Tokens struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	ExpiresIn        int       `json:"expires_in"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

// APIError is an error answer from Patchwright.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%s (%d %s)", e.Message, e.Status, e.Code) }

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error.Message == "" {
			e.Error.Message = strings.TrimSpace(string(data))
		}
		return &APIError{resp.StatusCode, e.Error.Code, e.Error.Message}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Login runs the device-code flow. It tells the person where to go on
// prompt (stderr in the command) and returns when they approve, deny, or the
// code expires.
func (c *Client) Login(ctx context.Context, clientName string, prompt io.Writer) (Tokens, error) {
	var dc struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URI        string `json:"verification_uri"`
		Complete   string `json:"verification_uri_complete"`
		ExpiresIn  int    `json:"expires_in"`
		Interval   int    `json:"interval"`
	}
	if err := c.post(ctx, "/api/v1/auth/device/code", map[string]string{"client_name": clientName}, &dc); err != nil {
		return Tokens{}, err
	}
	fmt.Fprintf(prompt, "To sign in, open %s\nand enter the code %s\n(or open %s directly).\nWaiting for approval...\n", dc.URI, dc.UserCode, dc.Complete)
	interval := time.Duration(dc.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	for {
		c.Sleep(interval)
		if err := ctx.Err(); err != nil {
			return Tokens{}, err
		}
		if time.Now().After(deadline.Add(interval)) {
			return Tokens{}, errors.New("the login code expired: run the command again")
		}
		var t Tokens
		err := c.post(ctx, "/api/v1/auth/device/token", map[string]string{"device_code": dc.DeviceCode}, &t)
		var ae *APIError
		switch {
		case err == nil:
			fmt.Fprintln(prompt, "Signed in.")
			return t, nil
		case errors.As(err, &ae) && ae.Code == "authorization_pending":
		case errors.As(err, &ae) && ae.Code == "slow_down":
			interval += 5 * time.Second
		default:
			return Tokens{}, err
		}
	}
}

// Refresh trades a refresh token for a new pair. The old refresh token
// stops working.
func (c *Client) Refresh(ctx context.Context, refresh string) (Tokens, error) {
	var t Tokens
	err := c.post(ctx, "/api/v1/auth/token/refresh", map[string]string{"refresh_token": refresh}, &t)
	return t, err
}

// Revoke ends the login a refresh token belongs to.
func (c *Client) Revoke(ctx context.Context, refresh string) error {
	return c.post(ctx, "/api/v1/auth/token/revoke", map[string]string{"refresh_token": refresh}, nil)
}

// Store keeps refresh tokens, one per Patchwright address, in a private file.
type Store struct{ Path string }

// DefaultStore is <user config dir>/patchwright/session.json.
func DefaultStore() (*Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	return &Store{Path: filepath.Join(dir, "patchwright", "session.json")}, nil
}

type stored struct {
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (s *Store) load() map[string]stored {
	m := map[string]stored{}
	if b, err := os.ReadFile(s.Path); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// Get returns the refresh token saved for url, if it is still valid.
func (s *Store) Get(url string) (string, bool) {
	e, ok := s.load()[url]
	if !ok || !e.ExpiresAt.After(time.Now()) {
		return "", false
	}
	return e.RefreshToken, true
}

// Put saves the refresh token for url (mode 0600, directory 0700).
func (s *Store) Put(url, refresh string, expires time.Time) error {
	m := s.load()
	m[url] = stored{refresh, expires}
	return s.write(m)
}

// Delete forgets url's token.
func (s *Store) Delete(url string) error {
	m := s.load()
	delete(m, url)
	return s.write(m)
}

func (s *Store) write(m map[string]stored) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// Renew gets a fresh access token from the stored refresh token and saves the
// new refresh token.
func Renew(ctx context.Context, c *Client, s *Store) (Tokens, error) {
	rt, ok := s.Get(c.BaseURL)
	if !ok {
		return Tokens{}, errors.New("not signed in to " + c.BaseURL + ": run `pwctl login` first")
	}
	t, err := c.Refresh(ctx, rt)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			_ = s.Delete(c.BaseURL)
			return Tokens{}, fmt.Errorf("the saved login is no longer valid (%s): run `pwctl login` again", ae.Message)
		}
		return Tokens{}, err
	}
	return t, s.Put(c.BaseURL, t.RefreshToken, t.RefreshExpiresAt)
}
