package kms

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/wilminator/patchwright/internal/vault"
)

// --- Transit ------------------------------------------------------------

// fakeTransit mimics the parts of Vault Transit we call. Ciphertext is
// "vault:vN:" + base64(plaintext XOR N).
type fakeTransit struct {
	mu        sync.Mutex
	version   int
	token     string
	logins    int
	namespace string
}

func xor(b []byte, v int) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ byte(v)
	}
	return out
}

func (f *fakeTransit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.namespace = r.Header.Get("X-Vault-Namespace")
	var in map[string]string
	_ = json.NewDecoder(r.Body).Decode(&in)
	if r.URL.Path == "/v1/auth/approle/login" {
		if in["role_id"] != "role" || in["secret_id"] != "sid" {
			w.WriteHeader(400)
			return
		}
		f.logins++
		f.token = fmt.Sprintf("tok%d", f.logins)
		fmt.Fprintf(w, `{"auth":{"client_token":%q}}`, f.token)
		return
	}
	if r.Header.Get("X-Vault-Token") != f.token {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"errors":["permission denied"]}`)
		return
	}
	switch r.URL.Path {
	case "/v1/transit/encrypt/patchwright":
		pt, _ := base64.StdEncoding.DecodeString(in["plaintext"])
		fmt.Fprintf(w, `{"data":{"ciphertext":"vault:v%d:%s"}}`, f.version, base64.StdEncoding.EncodeToString(xor(pt, f.version)))
	case "/v1/transit/decrypt/patchwright":
		var v int
		var b64 string
		if _, err := fmt.Sscanf(strings.Replace(in["ciphertext"], ":", " ", 2), "vault v%d %s", &v, &b64); err != nil {
			w.WriteHeader(400)
			return
		}
		ct, _ := base64.StdEncoding.DecodeString(b64)
		fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, base64.StdEncoding.EncodeToString(xor(ct, v)))
	default:
		w.WriteHeader(404)
	}
}

func TestTransit(t *testing.T) {
	ctx := context.Background()
	f := &fakeTransit{version: 1}
	srv := httptest.NewServer(f)
	defer srv.Close()

	tr, err := NewTransit(TransitSettings{Address: srv.URL, RoleID: "role", SecretID: "sid", Namespace: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Probe(ctx, tr); err != nil {
		t.Fatal(err)
	}
	if f.namespace != "ops" {
		t.Fatalf("namespace header %q", f.namespace)
	}
	ring, _ := vault.NewRemoteKeyRing(tr)
	s := vault.New(ring)
	ct, wk, err := s.Seal(ctx, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if ring.NeedsRewrap(wk) {
		t.Fatal("fresh blob needs rewrap")
	}

	// Token expiry: AppRole logs in again transparently.
	f.mu.Lock()
	f.token = "expired-elsewhere"
	f.mu.Unlock()
	if pt, err := s.Open(ctx, ct, wk); err != nil || string(pt) != "secret" {
		t.Fatalf("open after token expiry: %q %v", pt, err)
	}

	// Rotation in Vault: the next wrap uses v2; the v1 blob becomes stale.
	f.mu.Lock()
	f.version = 2
	f.mu.Unlock()
	if _, _, err := s.Seal(ctx, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if !ring.NeedsRewrap(wk) {
		t.Fatal("v1 blob should need rewrap after rotation")
	}
	wk2, changed, err := ring.Rewrap(ctx, wk)
	if err != nil || !changed || !bytes.Contains(wk2, []byte("vault:v2:")) {
		t.Fatalf("rewrap: %v %v %q", changed, err, wk2)
	}
	if pt, err := s.Open(ctx, ct, wk2); err != nil || string(pt) != "secret" {
		t.Fatalf("open rewrapped: %q %v", pt, err)
	}
}

func TestTransitValidation(t *testing.T) {
	for _, s := range []TransitSettings{
		{Address: "ftp://x", Token: "t"},
		{Address: "https://v:8200"},
		{Address: "https://v:8200", Token: "t", Key: "../sys"},
		{Address: "https://v:8200", Token: "t", Mount: "a/../sys"},
	} {
		if _, err := NewTransit(s); err == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
	tr, _ := NewTransit(TransitSettings{Address: "https://v:8200", Token: "t"})
	if _, err := tr.Unwrap(context.Background(), "transit:../../sys/x", []byte("vault:v1:AA==")); err == nil {
		t.Fatal("path traversal in ref accepted")
	}
}

// --- AWS ------------------------------------------------------------------

type fakeAWS struct{ arn string }

func (f *fakeAWS) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	if in.EncryptionContext["app"] != "patchwright" {
		return nil, fmt.Errorf("missing context")
	}
	return &kms.EncryptOutput{KeyId: awssdk.String(f.arn), CiphertextBlob: append([]byte(f.arn+"|"), xor(in.Plaintext, 9)...)}, nil
}

func (f *fakeAWS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	pre := []byte(awssdk.ToString(in.KeyId) + "|")
	if !bytes.HasPrefix(in.CiphertextBlob, pre) || in.EncryptionContext["purpose"] != "vault-data-key" {
		return nil, fmt.Errorf("IncorrectKeyException")
	}
	return &kms.DecryptOutput{Plaintext: xor(in.CiphertextBlob[len(pre):], 9)}, nil
}

func TestAWS(t *testing.T) {
	ctx := context.Background()
	f := &fakeAWS{arn: "arn:aws:kms:eu-west-1:111122223333:key/one"}
	a := &AWS{client: f, keyID: "alias/patchwright"}
	if err := Probe(ctx, a); err != nil {
		t.Fatal(err)
	}
	if a.CurrentRef() != "awskms:"+f.arn {
		t.Fatalf("ref %q", a.CurrentRef())
	}
	ring, _ := vault.NewRemoteKeyRing(a)
	s := vault.New(ring)
	ct, wk, _ := s.Seal(ctx, []byte("pw"))

	// Alias moved to a new key: old blob still opens via its own ARN and
	// is flagged for rewrap.
	f2 := &fakeAWS{arn: "arn:aws:kms:eu-west-1:111122223333:key/two"}
	a.client = multiAWS{f, f2}
	_ = Probe(ctx, a)
	if !ring.NeedsRewrap(wk) {
		t.Fatal("blob from old key should need rewrap")
	}
	if pt, err := s.Open(ctx, ct, wk); err != nil || string(pt) != "pw" {
		t.Fatalf("open: %q %v", pt, err)
	}
}

// multiAWS encrypts with the last key and decrypts with whichever matches.
type multiAWS []*fakeAWS

func (m multiAWS) Encrypt(ctx context.Context, in *kms.EncryptInput, o ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return m[len(m)-1].Encrypt(ctx, in, o...)
}
func (m multiAWS) Decrypt(ctx context.Context, in *kms.DecryptInput, o ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	for _, f := range m {
		if f.arn == awssdk.ToString(in.KeyId) {
			return f.Decrypt(ctx, in, o...)
		}
	}
	return nil, fmt.Errorf("NotFound")
}

// --- Azure ----------------------------------------------------------------

type fakeCred struct{}

func (fakeCred) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "tok:" + strings.Join(o.Scopes, ","), ExpiresOn: time.Now().Add(time.Hour)}, nil
}

type fakeKV struct {
	mu      sync.Mutex
	version string
	hosts   []string
}

func (f *fakeKV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, r.Host)
	if r.Header.Get("Authorization") != "Bearer tok:https://vault.test/.default" || r.URL.Query().Get("api-version") != azureAPIVersion {
		w.WriteHeader(401)
		return
	}
	base := "https://pw.vault.test/keys/k"
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/keys/k":
		fmt.Fprintf(w, `{"key":{"kid":%q}}`, base+"/"+f.version)
	case strings.HasSuffix(p, "/wrapkey"), strings.HasSuffix(p, "/unwrapkey"):
		ver := strings.Split(p, "/")[3]
		var in azureKeyOp
		_ = json.NewDecoder(r.Body).Decode(&in)
		v, _ := base64.RawURLEncoding.DecodeString(in.Value)
		out := xor(v, len(ver))
		if strings.HasSuffix(p, "/wrapkey") {
			out = append([]byte(ver), out...)
		} else {
			if !bytes.HasPrefix(v, []byte(ver)) {
				w.WriteHeader(400)
				return
			}
			out = xor(v[len(ver):], len(ver))
		}
		fmt.Fprintf(w, `{"kid":%q,"value":%q}`, base+"/"+ver, base64.RawURLEncoding.EncodeToString(out))
	default:
		w.WriteHeader(404)
	}
}

func TestAzure(t *testing.T) {
	ctx := context.Background()
	f := &fakeKV{version: "v1"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	// Send every request for *.vault.test to the test server.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test server
	keyURL, suffix, err := parseAzureKeyURL("https://pw.vault.test/keys/k/oldversion")
	if err != nil || suffix != "vault.test" || keyURL != "https://pw.vault.test/keys/k" {
		t.Fatal(keyURL, suffix, err)
	}
	a := newAzure(fakeCred{}, &http.Client{Transport: tr}, keyURL, suffix, "RSA-OAEP-256")
	if err := Probe(ctx, a); err != nil {
		t.Fatal(err)
	}
	ring, _ := vault.NewRemoteKeyRing(a)
	s := vault.New(ring)
	ct, wk, err := s.Seal(ctx, []byte("azure"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(wk, []byte("azurekv:RSA-OAEP-256:https://pw.vault.test/keys/k/v1")) {
		t.Fatalf("ref missing: %q", wk)
	}
	// Rotation in Azure: picked up at the next refresh.
	f.mu.Lock()
	f.version = "v22"
	f.mu.Unlock()
	a.mu.Lock()
	a.resolved = time.Time{}
	a.mu.Unlock()
	if _, _, err := s.Seal(ctx, []byte("y")); err != nil {
		t.Fatal(err)
	}
	if !ring.NeedsRewrap(wk) {
		t.Fatal("v1 blob should need rewrap")
	}
	if pt, err := s.Open(ctx, ct, wk); err != nil || string(pt) != "azure" {
		t.Fatalf("open old version: %q %v", pt, err)
	}

	// A tampered ref naming another host must not receive our token.
	n := len(f.hosts)
	evil := "azurekv:RSA-OAEP-256:https://evil.example.com/keys/k/v1"
	if _, err := a.Unwrap(ctx, evil, []byte("x")); err == nil || len(f.hosts) != n {
		t.Fatal("token sent to foreign host")
	}
}

func TestSettingsValidate(t *testing.T) {
	if (Settings{Provider: "gcp"}).Validate() == nil {
		t.Fatal("unknown provider accepted")
	}
	if (Settings{Provider: KindAWS, Previous: KindAWS}).Validate() == nil {
		t.Fatal("same previous accepted")
	}
	if err := (Settings{Provider: KindAWS, Previous: KindTransit}).Validate(); err != nil {
		t.Fatal(err)
	}
}
