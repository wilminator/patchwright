package kms

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TransitSettings configures HashiCorp Vault / OpenBao Transit.
//
// Authentication is a token (simplest; use a periodic token so it does not
// expire) or AppRole (role id + secret id; Patchwright logs in at start and
// again whenever Vault answers 403, so short token TTLs are fine).
type TransitSettings struct {
	Address   string `yaml:"address"`    // PATCHWRIGHT_KMS_TRANSIT_ADDR, e.g. https://vault.example.com:8200
	Mount     string `yaml:"mount"`      // PATCHWRIGHT_KMS_TRANSIT_MOUNT, default "transit"
	Key       string `yaml:"key"`        // PATCHWRIGHT_KMS_TRANSIT_KEY, default "patchwright"
	Namespace string `yaml:"namespace"`  // PATCHWRIGHT_KMS_TRANSIT_NAMESPACE (Vault Enterprise / OpenBao namespaces)
	CACert    string `yaml:"ca_cert"`    // PATCHWRIGHT_KMS_TRANSIT_CACERT: PEM file to trust for Vault's TLS
	AuthMount string `yaml:"auth_mount"` // PATCHWRIGHT_KMS_TRANSIT_AUTH_MOUNT, default "approle"
	RoleID    string `yaml:"role_id"`    // PATCHWRIGHT_KMS_TRANSIT_ROLE_ID
	Token     string `yaml:"-"`          // PATCHWRIGHT_KMS_TRANSIT_TOKEN(_FILE), secret patchwright_kms_transit_token
	SecretID  string `yaml:"-"`          // PATCHWRIGHT_KMS_TRANSIT_SECRET_ID(_FILE), secret patchwright_kms_transit_secret_id
}

// Transit is a vault.Remote backed by a Transit key. Refs look like
// "transit:<mount>/<key>"; the ciphertext is Vault's own "vault:vN:…"
// string, whose N is the key version. Rotating the key inside Vault
// (`vault write -f transit/keys/patchwright/rotate`) makes new wraps use
// version N+1 at once, with no Patchwright restart; old versions keep
// decrypting until min_decryption_version is raised, and rewrap-secrets
// moves every stored blob to the newest version first.
type Transit struct {
	s      TransitSettings
	base   *url.URL
	client *http.Client

	mu     sync.Mutex
	token  string
	latest atomic.Int64 // newest key version seen in a wrap
}

var transitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]*$`)

// NewTransit validates the settings and builds the HTTP client.
func NewTransit(s TransitSettings) (*Transit, error) {
	if s.Mount == "" {
		s.Mount = "transit"
	}
	if s.Key == "" {
		s.Key = "patchwright"
	}
	if s.AuthMount == "" {
		s.AuthMount = "approle"
	}
	s.Mount = strings.Trim(s.Mount, "/")
	if err := checkTransitPath(s.Mount, s.Key); err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimRight(s.Address, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("kms transit: PATCHWRIGHT_KMS_TRANSIT_ADDR must be an http(s) URL")
	}
	if s.Token == "" && (s.RoleID == "" || s.SecretID == "") {
		return nil, errors.New("kms transit: set PATCHWRIGHT_KMS_TRANSIT_TOKEN, or PATCHWRIGHT_KMS_TRANSIT_ROLE_ID plus PATCHWRIGHT_KMS_TRANSIT_SECRET_ID")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if s.CACert != "" {
		pem, err := os.ReadFile(s.CACert)
		if err != nil {
			return nil, fmt.Errorf("kms transit: CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("kms transit: CA cert file holds no PEM certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &Transit{s: s, base: u, client: &http.Client{Transport: tr, Timeout: 30 * time.Second}, token: s.Token}, nil
}

// checkTransitPath refuses names that could escape the mount ("..", "?").
func checkTransitPath(mount, key string) error {
	for _, seg := range strings.Split(mount, "/") {
		if !transitName.MatchString(seg) || seg == ".." {
			return fmt.Errorf("kms transit: invalid mount %q", mount)
		}
	}
	if !transitName.MatchString(key) || strings.Contains(key, "..") {
		return fmt.Errorf("kms transit: invalid key name %q", key)
	}
	return nil
}

func (t *Transit) Kind() string       { return KindTransit }
func (t *Transit) CurrentRef() string { return KindTransit + ":" + t.s.Mount + "/" + t.s.Key }

// Wrap encrypts with the configured key.
func (t *Transit) Wrap(ctx context.Context, dataKey []byte) (string, []byte, error) {
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	path := "/v1/" + t.s.Mount + "/encrypt/" + t.s.Key
	if err := t.call(ctx, path, map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dataKey)}, &out); err != nil {
		return "", nil, err
	}
	v, ok := transitVersion(out.Data.Ciphertext)
	if !ok {
		return "", nil, errors.New("unexpected ciphertext format from Vault")
	}
	for { // remember the newest version; never go backwards
		cur := t.latest.Load()
		if v <= cur || t.latest.CompareAndSwap(cur, v) {
			break
		}
	}
	return t.CurrentRef(), []byte(out.Data.Ciphertext), nil
}

// Unwrap decrypts with the mount and key named in ref, so a blob made
// before the key was renamed still opens (same Vault, same token).
func (t *Transit) Unwrap(ctx context.Context, ref string, ct []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(ref, KindTransit+":")
	i := strings.LastIndex(rest, "/")
	if !ok || i <= 0 {
		return nil, fmt.Errorf("bad transit ref %q", ref)
	}
	mount, key := rest[:i], rest[i+1:]
	if err := checkTransitPath(mount, key); err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := t.call(ctx, "/v1/"+mount+"/decrypt/"+key, map[string]string{"ciphertext": string(ct)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// IsCurrent: same key, and made with the newest key version seen.
func (t *Transit) IsCurrent(ref string, ct []byte) bool {
	if ref != t.CurrentRef() {
		return false
	}
	v, ok := transitVersion(string(ct))
	return ok && v >= t.latest.Load()
}

// transitVersion reads N from "vault:vN:…".
func transitVersion(ct string) (int64, bool) {
	parts := strings.SplitN(ct, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return 0, false
	}
	n, err := strconv.ParseInt(parts[1][1:], 10, 64)
	return n, err == nil && n > 0
}

// call POSTs body to path. With AppRole it logs in first if needed and
// once more after a 403 (expired token).
func (t *Transit) call(ctx context.Context, path string, body, out any) error {
	for attempt := 0; ; attempt++ {
		tok, err := t.currentToken(ctx)
		if err != nil {
			return err
		}
		status, err := t.post(ctx, path, tok, body, out)
		if status == http.StatusForbidden && attempt == 0 && t.s.RoleID != "" {
			t.mu.Lock()
			if t.token == tok {
				t.token = ""
			}
			t.mu.Unlock()
			continue
		}
		return err
	}
}

func (t *Transit) currentToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" {
		return t.token, nil
	}
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	path := "/v1/auth/" + strings.Trim(t.s.AuthMount, "/") + "/login"
	if _, err := t.post(ctx, path, "", map[string]string{"role_id": t.s.RoleID, "secret_id": t.s.SecretID}, &out); err != nil {
		return "", fmt.Errorf("approle login: %w", err)
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("approle login returned no token")
	}
	t.token = out.Auth.ClientToken
	return t.token, nil
}

func (t *Transit) post(ctx context.Context, path, token string, body, out any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base.String()+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if t.s.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", t.s.Namespace)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return resp.StatusCode, fmt.Errorf("vault %s: HTTP %d %s", path, resp.StatusCode, strings.Join(e.Errors, "; "))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, fmt.Errorf("vault %s: %w", path, err)
	}
	return resp.StatusCode, nil
}
