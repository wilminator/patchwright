package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/config"
	"github.com/wilminator/patchwright/internal/pki"
)

func newDeploy(t *testing.T) (*certDeploy, *http.ServeMux) {
	t.Helper()
	cfg := &config.Config{PublicURL: "https://pw.example.com:8444", TLSDir: t.TempDir(),
		CertDeployToken: strings.Repeat("t", 40)}
	fc, err := setupWebTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := &certDeploy{cfg: cfg, cert: fc}
	mux := http.NewServeMux()
	d.routes(mux)
	return d, mux
}

func readPair(t *testing.T, host string) (cert, key string) {
	t.Helper()
	cf, kf, err := pki.EnsureSelfSigned(t.TempDir(), []string{host}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := os.ReadFile(cf)
	k, _ := os.ReadFile(kf)
	return string(c), string(k)
}

func post(mux *http.ServeMux, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/v1/tls/certificate", strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestCertDeploy(t *testing.T) {
	d, mux := newDeploy(t)
	c, k := readPair(t, "pw.example.com")
	body := func(c, k string) string {
		return `{"certificate_pem":` + jsonStr(c) + `,"private_key_pem":` + jsonStr(k) + `}`
	}
	if w := post(mux, "", body(c, k)); w.Code != 401 {
		t.Errorf("no token: %d", w.Code)
	}
	if w := post(mux, "wrong", body(c, k)); w.Code != 401 {
		t.Errorf("wrong token: %d", w.Code)
	}
	wc, _ := readPair(t, "other.example.com")
	_, wk := readPair(t, "pw.example.com")
	if w := post(mux, d.cfg.CertDeployToken, body(wc, wk)); w.Code != 422 {
		t.Errorf("mismatched pair: %d %s", w.Code, w.Body)
	}
	oc, ok := readPair(t, "other.example.com")
	if w := post(mux, d.cfg.CertDeployToken, body(oc, ok)); w.Code != 422 {
		t.Errorf("wrong host: %d %s", w.Code, w.Body)
	}
	w := post(mux, d.cfg.CertDeployToken, body(c, k))
	if w.Code != 200 {
		t.Fatalf("install: %d %s", w.Code, w.Body)
	}
	leaf, _ := d.cert.Leaf()
	if pki.SPKIPin(leaf) == "" || leaf.VerifyHostname("pw.example.com") != nil {
		t.Fatal("new certificate not served")
	}
	// Survives a restart: the installed pair wins over the generated one.
	fc2, err := setupWebTLS(d.cfg)
	if err != nil {
		t.Fatal(err)
	}
	l2, _ := fc2.Leaf()
	if !l2.Equal(leaf) {
		t.Error("installed certificate not used after restart")
	}
	if pin := webPin(d.cfg); pin.IsSet() {
		t.Error("installed certificate must not be pinned")
	}
	if _, err := os.Stat(filepath.Join(d.cfg.TLSDir, "imported.key")); err != nil {
		t.Error(err)
	}
}

func TestCertDeployDisabledWithoutToken(t *testing.T) {
	d, mux := newDeploy(t)
	d.cfg.CertDeployToken = ""
	if w := post(mux, "x", "{}"); w.Code != 404 {
		t.Errorf("disabled endpoint answered %d", w.Code)
	}
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }
