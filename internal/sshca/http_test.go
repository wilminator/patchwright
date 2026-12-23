package sshca

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPublicEndpointsServeKeysAndScript(t *testing.T) {
	clock := time.Now()
	s, _, _ := newSvc(&clock)
	mux := http.NewServeMux()
	(&API{S: s, PublicURL: "https://pw.example.com:8444/"}).Routes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/ssh-ca/trusted-keys", nil))
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "ssh-ed25519 ") || strings.Contains(rec.Body.String(), "PRIVATE") {
		t.Fatalf("trusted-keys: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/ssh-ca/setup.sh", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(body, "#!/bin/sh") || !strings.Contains(body, "PW_URL='https://pw.example.com:8444'") {
		t.Fatalf("setup.sh not filled in: %d", rec.Code)
	}
	if strings.Contains(body, "PW_URL='__PATCHWRIGHT_URL__'") {
		t.Fatal("placeholder left in the script")
	}
	// Changing anything needs a login.
	for _, req := range []*http.Request{
		httptest.NewRequest("GET", "/api/v1/ssh-ca", nil),
		httptest.NewRequest("POST", "/api/v1/ssh-ca/rotate", nil),
		httptest.NewRequest("PUT", "/api/v1/ssh-ca/settings", strings.NewReader("{}")),
	} {
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a login: %d", req.Method, req.URL.Path, rec.Code)
		}
	}
}
