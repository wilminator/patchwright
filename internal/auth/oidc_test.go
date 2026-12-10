package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/wilminator/patchwright/internal/model"
)

// fakeIdP is a tiny OpenID Provider: discovery, JWKS and a token endpoint
// that checks the PKCE verifier and returns an RS256-signed ID token.
type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu        sync.Mutex
	challenge string         // code_challenge from the last authorize URL
	nonce     string         // nonce from the last authorize URL
	claims    map[string]any // extra ID token claims for the next login
	badNonce  bool
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{t: t, key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"userinfo_endpoint":                     f.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "u-123", "groups": []string{"from-userinfo"}})
	})
	mux.HandleFunc("POST /token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if r.Form.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	nonce := f.nonce
	if f.badNonce {
		nonce = "replayed"
	}
	claims := map[string]any{
		"iss": f.srv.URL, "sub": "u-123", "aud": "patchwright",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"nonce": nonce, "preferred_username": "alice", "name": "Alice", "email": "alice@example.com",
	}
	for k, v := range f.claims {
		claims[k] = v
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		f.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	idToken, _ := jws.CompactSerialize()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken,
	})
}

// ssoLogin walks the browser side of the flow and returns the callback
// response.
func ssoLogin(t *testing.T, e *testEnv, idp *fakeIdP, tamperState bool) *httptest.ResponseRecorder {
	t.Helper()
	rec := e.do("GET", "/api/v1/auth/oidc/login?return_to=/servers", "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if loc.Path != "/authorize" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "patchwright" {
		t.Fatalf("authorize URL: %s", loc)
	}
	idp.mu.Lock()
	idp.challenge, idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	idp.mu.Unlock()
	var stateCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == oidcStateCookie {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no state cookie")
	}
	state := q.Get("state")
	if tamperState {
		state = "forged"
	}
	req := httptest.NewRequest("GET", "/api/v1/auth/oidc/callback?code=good-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(stateCookie)
	out := httptest.NewRecorder()
	e.h.ServeHTTP(out, req)
	return out
}

func sessionFrom(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func TestOIDCEndToEnd(t *testing.T) {
	idp := newFakeIdP(t)
	e := newEnv(t, Config{OIDC: OIDCConfig{
		Issuer: idp.srv.URL, ClientID: "patchwright", ClientSecret: "s",
		RedirectURL: "http://patchwright.test/api/v1/auth/oidc/callback",
		DisplayName: "FakeIdP",
		Mappings:    []model.RoleMapping{{ClaimValue: "patch-admins", Role: model.RoleAdmin}},
	}})
	e.st.groups = []model.Group{{ID: 7, Name: "web-prod"}}
	e.st.mappings = []model.RoleMapping{{Provider: "oidc", ClaimValue: "web-ops", Role: model.RoleOperator, Scope: "group:web-prod"}}

	if rec := e.do("GET", "/api/v1/auth/providers", "", ""); rec.Body.String() != `{"local":true,"oidc":{"enabled":true,"name":"FakeIdP"}}`+"\n" {
		t.Fatalf("providers: %s", rec.Body)
	}

	// First login: DB mapping (group) and config mapping (global) both apply.
	idp.claims = map[string]any{"groups": []string{"patch-admins", "web-ops", "unrelated"}}
	rec := ssoLogin(t, e, idp, false)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/servers" {
		t.Fatalf("callback: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	c := sessionFrom(rec)
	p, ok := e.svc.principalFromSession(t.Context(), c)
	if !ok || p.Username != "alice" || !p.Has(model.RoleAdmin) || p.GroupRoles[7] != model.RoleOperator {
		t.Fatalf("principal: %+v %v", p, ok)
	}
	u, _ := e.st.GetUserBySubject(t.Context(), "oidc", "u-123")
	if u.Email != "alice@example.com" || u.Source != "oidc" {
		t.Fatalf("user: %+v", u)
	}

	// Second login with fewer groups: roles are replaced, same user row.
	idp.claims = map[string]any{"groups": "web-ops"}
	rec = ssoLogin(t, e, idp, false)
	p, _ = e.svc.principalFromSession(t.Context(), sessionFrom(rec))
	if p.UserID != u.ID || p.Has(model.RoleViewer) || p.GroupRoles[7] != model.RoleOperator {
		t.Fatalf("second login principal: %+v", p)
	}

	// Claim missing from the ID token: fall back to UserInfo.
	idp.claims = nil
	e.st.mappings = append(e.st.mappings, model.RoleMapping{Provider: "oidc", ClaimValue: "from-userinfo", Role: model.RoleViewer})
	rec = ssoLogin(t, e, idp, false)
	p, _ = e.svc.principalFromSession(t.Context(), sessionFrom(rec))
	if !p.Has(model.RoleViewer) || p.Has(model.RoleOperator) {
		t.Fatalf("userinfo fallback: %+v", p)
	}

	// Forged state is rejected.
	rec = ssoLogin(t, e, idp, true)
	if rec.Header().Get("Location") != "/login?error=sso_failed" || sessionFrom(rec) != "" {
		t.Fatalf("forged state: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	// Wrong nonce in the ID token is rejected.
	idp.badNonce = true
	rec = ssoLogin(t, e, idp, false)
	if rec.Header().Get("Location") != "/login?error=sso_failed" || sessionFrom(rec) != "" {
		t.Fatalf("bad nonce: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	idp.badNonce = false

	// Disabled SSO users can't log in.
	u, _ = e.st.GetUserBySubject(t.Context(), "oidc", "u-123")
	u.Disabled = true
	e.st.users[u.ID] = u
	rec = ssoLogin(t, e, idp, false)
	if sessionFrom(rec) != "" {
		t.Fatal("disabled SSO user logged in")
	}
}

func TestOIDCUsernameCollision(t *testing.T) {
	idp := newFakeIdP(t)
	e := newEnv(t, Config{OIDC: OIDCConfig{
		Issuer: idp.srv.URL, ClientID: "patchwright", RedirectURL: "http://x/cb",
	}})
	// The IdP claims to be "admin": must NOT merge into the local admin.
	idp.claims = map[string]any{"preferred_username": "admin"}
	rec := ssoLogin(t, e, idp, false)
	p, ok := e.svc.principalFromSession(t.Context(), sessionFrom(rec))
	if !ok || p.Username != "admin@oidc" || p.UserID == 1 || len(p.Roles) != 0 {
		t.Fatalf("collision: %+v %v", p, ok)
	}
}

func TestOIDCCookieTamper(t *testing.T) {
	e := newEnv(t, Config{})
	v, _ := e.svc.sealCookie(oidcState{State: "s"})
	raw, _ := base64.RawURLEncoding.DecodeString(v)
	raw[len(raw)-1] ^= 1
	var st oidcState
	if err := e.svc.openCookie(base64.RawURLEncoding.EncodeToString(raw), &st); err == nil {
		t.Fatal("tampered cookie accepted")
	}
	if err := e.svc.openCookie(v, &st); err != nil || st.State != "s" {
		t.Fatalf("round trip: %v", err)
	}
}
