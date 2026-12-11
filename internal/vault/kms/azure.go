package kms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// AzureSettings configures Azure Key Vault or Managed HSM. Without a client
// secret, credentials come from DefaultAzureCredential: managed identity,
// workload identity, or AZURE_* environment variables.
type AzureSettings struct {
	// KeyURL: https://<vault>.vault.azure.net/keys/<name> (any version is
	// ignored: new wraps use the key's current version).
	// PATCHWRIGHT_KMS_AZURE_KEY_URL.
	KeyURL string `yaml:"key_url"`
	// Algorithm: RSA-OAEP-256 (default; RSA keys, Standard or Premium
	// vault) or A256KW (AES keys, Managed HSM only).
	// PATCHWRIGHT_KMS_AZURE_ALGORITHM.
	Algorithm    string `yaml:"algorithm"`
	TenantID     string `yaml:"tenant_id"` // PATCHWRIGHT_KMS_AZURE_TENANT_ID (with a client secret)
	ClientID     string `yaml:"client_id"` // PATCHWRIGHT_KMS_AZURE_CLIENT_ID (with a client secret)
	ClientSecret string `yaml:"-"`         // PATCHWRIGHT_KMS_AZURE_CLIENT_SECRET(_FILE), secret patchwright_kms_azure_client_secret
}

// azureAPIVersion is the Key Vault data-plane REST version. 7.4 is GA and
// supported by both Key Vault and Managed HSM.
const azureAPIVersion = "7.4"

// Azure is a vault.Remote using the Key Vault wrapkey/unwrapkey operations
// over REST (the azkeys SDK needs a newer Go than this module's toolchain;
// see decisions.md #16). Refs are "azurekv:<alg>:<versioned key id>".
// Rotating the key in Azure (manually or with a rotation policy) creates a
// new version: new wraps use it at once, older versions keep unwrapping
// while enabled, and rewrap-secrets moves stored blobs to the new version.
type Azure struct {
	cred     azcore.TokenCredential
	client   *http.Client
	keyURL   string // versionless
	suffix   string // service domain, e.g. "vault.azure.net"
	scope    string
	alg      string
	mu       sync.Mutex
	current  string    // versioned kid new wraps use
	resolved time.Time // when current was last looked up
}

// azureRefresh is how often the current key version is looked up again, so
// a rotation done in Azure is picked up without a restart.
const azureRefresh = time.Hour

// NewAzure validates the key URL and picks the credential.
func NewAzure(s AzureSettings) (*Azure, error) {
	keyURL, suffix, err := parseAzureKeyURL(s.KeyURL)
	if err != nil {
		return nil, err
	}
	alg := s.Algorithm
	if alg == "" {
		alg = "RSA-OAEP-256"
	}
	if alg != "RSA-OAEP-256" && alg != "A256KW" {
		return nil, fmt.Errorf("kms azurekv: algorithm %q not supported (RSA-OAEP-256 or A256KW)", alg)
	}
	var cred azcore.TokenCredential
	if s.ClientSecret != "" {
		cred, err = azidentity.NewClientSecretCredential(s.TenantID, s.ClientID, s.ClientSecret, nil)
	} else {
		cred, err = azidentity.NewDefaultAzureCredential(nil)
	}
	if err != nil {
		return nil, fmt.Errorf("kms azurekv: credential: %w", err)
	}
	return newAzure(cred, &http.Client{Timeout: 30 * time.Second}, keyURL, suffix, alg), nil
}

func newAzure(cred azcore.TokenCredential, c *http.Client, keyURL, suffix, alg string) *Azure {
	return &Azure{cred: cred, client: c, keyURL: keyURL, suffix: suffix, scope: "https://" + suffix + "/.default", alg: alg}
}

// parseAzureKeyURL returns https://host/keys/name and the service domain
// (host without the vault name), which is also the token audience.
func parseAzureKeyURL(raw string) (keyURL, suffix string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", "", errors.New("kms azurekv: PATCHWRIGHT_KMS_AZURE_KEY_URL must be https://<vault>.vault.azure.net/keys/<name>")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "keys" || parts[1] == "" {
		return "", "", errors.New("kms azurekv: key URL path must be /keys/<name>[/<version>]")
	}
	_, suffix, ok := strings.Cut(u.Hostname(), ".")
	if !ok || !strings.Contains(suffix, ".") {
		return "", "", errors.New("kms azurekv: key URL host must be <vault>.<service domain>")
	}
	return "https://" + u.Host + "/keys/" + parts[1], suffix, nil
}

func (a *Azure) Kind() string { return KindAzure }

func (a *Azure) CurrentRef() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != "" {
		return KindAzure + ":" + a.alg + ":" + a.current
	}
	return KindAzure + ":" + a.alg + ":" + a.keyURL
}

type azureKeyOp struct {
	Alg   string `json:"alg,omitempty"`
	Value string `json:"value"`
	Kid   string `json:"kid,omitempty"`
}

// currentKid returns the versioned key id to wrap with, asking Key Vault
// for the key's newest version at start and then hourly. This needs the
// "get" key permission, which the built-in role "Key Vault Crypto Service
// Encryption User" has alongside wrapKey and unwrapKey.
func (a *Azure) currentKid(ctx context.Context) (string, error) {
	a.mu.Lock()
	kid, at := a.current, a.resolved
	a.mu.Unlock()
	if kid != "" && time.Since(at) < azureRefresh {
		return kid, nil
	}
	var out struct {
		Key struct {
			Kid string `json:"kid"`
		} `json:"key"`
	}
	if err := a.do(ctx, http.MethodGet, a.keyURL, nil, &out); err != nil {
		if kid != "" {
			return kid, nil // keep using the known version if the refresh fails
		}
		return "", err
	}
	if !strings.HasPrefix(out.Key.Kid, a.keyURL+"/") {
		return "", fmt.Errorf("key vault returned unexpected key id %q", out.Key.Kid)
	}
	a.mu.Lock()
	a.current, a.resolved = out.Key.Kid, time.Now()
	a.mu.Unlock()
	return out.Key.Kid, nil
}

func (a *Azure) Wrap(ctx context.Context, dataKey []byte) (string, []byte, error) {
	kid, err := a.currentKid(ctx)
	if err != nil {
		return "", nil, err
	}
	var out azureKeyOp
	if err := a.opAlg(ctx, a.alg, kid+"/wrapkey", dataKey, &out); err != nil {
		return "", nil, err
	}
	if out.Kid == "" {
		return "", nil, errors.New("Key Vault returned no key id")
	}
	ct, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(out.Value, "="))
	if err != nil {
		return "", nil, err
	}
	return KindAzure + ":" + a.alg + ":" + out.Kid, ct, nil
}

func (a *Azure) Unwrap(ctx context.Context, ref string, ct []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(ref, KindAzure+":")
	alg, kid, ok2 := strings.Cut(rest, ":")
	if !ok || !ok2 {
		return nil, fmt.Errorf("bad azurekv ref %q", ref)
	}
	// The kid comes from the database. Only send our bearer token to the
	// same Key Vault service domain, never to whatever host a tampered
	// row names.
	u, err := url.Parse(kid)
	if err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Hostname(), "."+a.suffix) || !strings.HasPrefix(u.Path, "/keys/") {
		return nil, fmt.Errorf("azurekv ref %q is not a key in %s", ref, a.suffix)
	}
	var out azureKeyOp
	if err := a.opAlg(ctx, alg, kid+"/unwrapkey", ct, &out); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(out.Value, "="))
}

func (a *Azure) IsCurrent(ref string, _ []byte) bool { return ref == a.CurrentRef() }

func (a *Azure) opAlg(ctx context.Context, alg, opURL string, value []byte, out *azureKeyOp) error {
	body, _ := json.Marshal(azureKeyOp{Alg: alg, Value: base64.RawURLEncoding.EncodeToString(value)})
	return a.do(ctx, http.MethodPost, opURL, body, out)
}

func (a *Azure) do(ctx context.Context, method, u string, body []byte, out any) error {
	tok, err := a.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{a.scope}})
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u+"?api-version="+azureAPIVersion, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("key vault: HTTP %d %s %s", resp.StatusCode, e.Error.Code, e.Error.Message)
	}
	return json.Unmarshal(raw, out)
}
