package pwctl

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeServer(t *testing.T, polls *int) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		reply := func(status int, v any) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		fail := func(code string) {
			reply(400, map[string]any{"error": map[string]string{"code": code, "message": code}})
		}
		switch r.URL.Path {
		case "/api/v1/auth/device/code":
			reply(200, map[string]any{"device_code": "pwd_x", "user_code": "BCDF-GHJK", "verification_uri": "https://pw/device",
				"verification_uri_complete": "https://pw/device?code=BCDF-GHJK", "expires_in": 600, "interval": 1})
		case "/api/v1/auth/device/token":
			*polls++
			switch *polls {
			case 1:
				fail("authorization_pending")
			case 2:
				fail("slow_down")
			default:
				reply(200, Tokens{AccessToken: "pwu_a1", RefreshToken: "pwr_r1", ExpiresIn: 900, RefreshExpiresAt: time.Now().Add(time.Hour)})
			}
		case "/api/v1/auth/token/refresh":
			if in["refresh_token"] != "pwr_r1" {
				reply(401, map[string]any{"error": map[string]string{"code": "unauthorized", "message": "invalid or expired refresh token"}})
				return
			}
			reply(200, Tokens{AccessToken: "pwu_a2", RefreshToken: "pwr_r2", ExpiresIn: 900, RefreshExpiresAt: time.Now().Add(time.Hour)})
		case "/api/v1/auth/token/revoke":
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestLoginRefreshAndStore(t *testing.T) {
	polls := 0
	srv := fakeServer(t, &polls)
	defer srv.Close()
	c, err := NewClient(srv.URL, "", true)
	if err != nil {
		t.Fatal(err)
	}
	c.Sleep = func(time.Duration) {}

	var prompt bytes.Buffer
	tok, err := c.Login(context.Background(), "test", &prompt)
	if err != nil || tok.AccessToken != "pwu_a1" || polls != 3 {
		t.Fatalf("login %+v %v polls=%d", tok, err, polls)
	}
	if !strings.Contains(prompt.String(), "BCDF-GHJK") || strings.Contains(prompt.String(), "pwu_") {
		t.Fatalf("prompt %q", prompt.String())
	}

	st := &Store{Path: filepath.Join(t.TempDir(), "cfg", "session.json")}
	if err := st.Put(c.BaseURL, tok.RefreshToken, tok.RefreshExpiresAt); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(st.Path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("session file %v %v", fi, err)
	}
	renewed, err := Renew(context.Background(), c, st)
	if err != nil || renewed.AccessToken != "pwu_a2" {
		t.Fatalf("renew %+v %v", renewed, err)
	}
	if rt, _ := st.Get(c.BaseURL); rt != "pwr_r2" {
		t.Fatalf("new refresh token not saved: %q", rt)
	}
	// The saved refresh token is now unknown to the server: the stored
	// login is dropped and the person is told to log in again.
	if err := st.Put(c.BaseURL, "pwr_stale", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := Renew(context.Background(), c, st); err == nil || !strings.Contains(err.Error(), "pwctl login") {
		t.Fatalf("stale: %v", err)
	}
	if _, ok := st.Get(c.BaseURL); ok {
		t.Fatal("stale login kept")
	}
	if _, err := Renew(context.Background(), c, st); err == nil {
		t.Fatal("renew without a login succeeded")
	}
	if err := c.Revoke(context.Background(), "pwr_x"); err != nil {
		t.Fatal(err)
	}
}
