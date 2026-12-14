package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// SessionCookie is the name of the login session cookie (docs/api.md).
const SessionCookie = "pw_session"

// CSRFHeader / CSRFValue: state-changing requests that carry the session
// cookie must also send this header. A malicious site can make a browser
// *send* our cookie, but it cannot add a custom header to a cross-site
// request without a CORS preflight, which we never approve.
const (
	CSRFHeader = "X-Requested-With"
	CSRFValue  = "patchwright"
)

// Config configures the auth Service.
type Config struct {
	// SessionTTL is how long a login lasts. Default 12h.
	SessionTTL time.Duration
	// PublicURL is the address people reach Patchwright at; command-line
	// logins send people there. If empty it is taken from the request.
	PublicURL string
	// AccessTTL, RefreshTTL and AbsoluteTTL are the lifetimes of command-line
	// login tokens: 15 minutes, 30 days (slides with each refresh) and 90
	// days (never extended) by default.
	AccessTTL, RefreshTTL, AbsoluteTTL time.Duration
	// CookieSecure sets the Secure flag on cookies; turn on whenever
	// Patchwright is served over HTTPS (it should be, outside a lab).
	CookieSecure bool
	// CookieKey (optional, 32 bytes) encrypts the short-lived OIDC
	// state cookie. If empty a random key is generated at startup, which
	// is fine for one replica; multiple replicas behind a load balancer
	// need the same key so a login started on one can finish on another.
	CookieKey []byte
	// OIDC is the single sign-on configuration; disabled if Issuer is "".
	OIDC OIDCConfig
	// BootstrapAdminPassword is used for the first "admin" account when the
	// database has no users (PATCHWRIGHT_ADMIN_PASSWORD). If empty, a
	// random password is generated and returned by Bootstrap.
	BootstrapAdminPassword string
}

// OIDCConfig configures OpenID Connect login (docs/architecture.md §7.2).
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string   // e.g. https://patch.example.com/api/v1/auth/oidc/callback
	Scopes       []string // default openid, profile, email
	// RoleClaim names the ID token claim whose values are matched against
	// role mappings. Dots walk nested objects ("realm_access.roles").
	// Default "groups".
	RoleClaim string
	// DisplayName is shown on the login button ("Okta"). Default "SSO".
	DisplayName string
	// Mappings from the config file. They are applied in addition to (a
	// union with) the mappings admins edit in the UI.
	Mappings []model.RoleMapping
}

// Service implements login, sessions and the user admin API.
type Service struct {
	store   store.Store
	cfg     Config
	limiter *loginLimiter
	// ipLimiter counts failed logins per client address whatever username
	// was tried, which stops one address spraying a single common password
	// across many accounts (the per-user limiter alone allows 5 tries per
	// account). Success does not reset it.
	ipLimiter *loginLimiter
	// deviceLimiter counts requests for command-line login codes per address;
	// deviceLimiter2 counts wrong codes typed by one signed-in user.
	deviceLimiter, deviceLimiter2 *loginLimiter
	cookieKey                     cipher.AEAD
	// providers are the external identity providers, keyed by their
	// Name(), which is also the URL segment and the user Source.
	providers map[string]Provider
	now       func() time.Time
	log       *slog.Logger
}

// New builds the auth service. It does not contact the IdP: OIDC
// discovery happens lazily at the first SSO login, so Patchwright still
// starts (and local admins can still log in) while the IdP is down.
func New(st store.Store, cfg Config) (*Service, error) {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	key := cfg.CookieKey
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("auth: CookieKey must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &Service{
		store:         st,
		cfg:           cfg,
		limiter:       newLoginLimiter(5, 15*time.Minute),
		ipLimiter:     newLoginLimiter(50, 15*time.Minute),
		deviceLimiter: newLoginLimiter(20, 10*time.Minute), deviceLimiter2: newLoginLimiter(10, 10*time.Minute),
		cookieKey: aead,
		providers: map[string]Provider{},
		now:       time.Now,
		log:       slog.Default().With("component", "auth"),
	}
	if cfg.OIDC.Issuer != "" {
		p, err := newOIDCProvider(cfg.OIDC, s)
		if err != nil {
			return nil, err
		}
		s.providers[p.Name()] = p
	}
	return s, nil
}

// Bootstrap creates the first admin account when the database has no
// users (docs/decisions.md #13). It returns the generated password, or ""
// if the password came from config or no account was needed. The caller
// should log a generated password exactly once.
func (s *Service) Bootstrap(ctx context.Context) (generatedPassword string, err error) {
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "", nil
	}
	pw := s.cfg.BootstrapAdminPassword
	if pw == "" {
		pw = randomToken(18) // 144 bits, 24 characters
		generatedPassword = pw
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	u, err := s.store.CreateUser(ctx, model.User{
		Username:    "admin",
		DisplayName: "Administrator",
		Source:      "local",
		Roles:       []model.Role{model.RoleAdmin, model.RoleServiceAdmin},
	}, hash)
	if err != nil {
		return "", fmt.Errorf("auth: bootstrap admin: %w", err)
	}
	s.audit(ctx, "system", "user.bootstrap", userTarget(u.ID), nil)
	return generatedPassword, nil
}

// randomToken returns n random bytes as unpadded base64url.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashSessionID turns the raw cookie value into the value stored in the
// DB. Storing only a hash means a leaked database backup can't be used to
// hijack live sessions. Plain SHA-256 (no salt, no argon2) is right here:
// the input is 256 random bits, so there is nothing to brute-force.
func hashSessionID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// startSession creates a session for u and sets the cookie.
func (s *Service) startSession(ctx context.Context, w http.ResponseWriter, u model.User) error {
	raw := randomToken(32)
	exp := s.now().Add(s.cfg.SessionTTL)
	if err := s.store.CreateSession(ctx, store.Session{ID: hashSessionID(raw), UserID: u.ID, ExpiresAt: exp.Unix()}); err != nil {
		return err
	}
	if err := s.store.TouchLogin(ctx, u.ID); err != nil {
		s.log.Warn("touch login", "user", u.ID, "err", err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    raw,
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true, // JavaScript can't read it, so XSS can't steal it
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (s *Service) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// Middleware authenticates each request from its session cookie and
// enforces the CSRF header rule. Requests without a valid session pass
// through with no Principal; auth.Require turns that into 401 where a
// login is needed, so public endpoints (login, healthz) keep working.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookie)
		if err != nil || c.Value == "" {
			if s.serveBearer(w, r, next) {
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !safeMethod(r.Method) && r.Header.Get(CSRFHeader) != CSRFValue {
			WriteError(w, http.StatusForbidden, "forbidden", "missing "+CSRFHeader+" header")
			return
		}
		p, ok := s.principalFromSession(r.Context(), c.Value)
		if !ok {
			// Stale or forged cookie: drop it so the browser stops sending it.
			s.clearSessionCookie(w)
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

func (s *Service) principalFromSession(ctx context.Context, raw string) (Principal, bool) {
	id := hashSessionID(raw)
	sess, err := s.store.GetSession(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("get session", "err", err)
		}
		return Principal{}, false
	}
	if s.now().Unix() >= sess.ExpiresAt {
		_ = s.store.DeleteSession(ctx, id)
		return Principal{}, false
	}
	u, err := s.store.GetUser(ctx, sess.UserID)
	if err != nil || u.Disabled {
		// Checking Disabled on every request means disabling a user takes
		// effect immediately, even for sessions that are already open.
		return Principal{}, false
	}
	return principalFor(u), true
}

// principalFor flattens a user's role grants into a Principal. Bindings
// with no group are global; for groups we keep only the highest role,
// which is all the "at least role X" checks need.
func principalFor(u model.User) Principal {
	p := Principal{UserID: u.ID, Username: u.Username, GroupRoles: map[int64]model.Role{}}
	seen := map[model.Role]bool{}
	addGlobal := func(r model.Role) {
		if r == model.RoleServiceAdmin {
			p.ServiceAdmin = true
			return
		}
		if r.Rank() > 0 && !seen[r] {
			seen[r] = true
			p.Roles = append(p.Roles, r)
		}
	}
	for _, r := range u.Roles {
		addGlobal(r)
	}
	for _, b := range u.GroupRoles {
		if b.GroupID == nil {
			addGlobal(b.Role)
			continue
		}
		if b.Role.Rank() > p.GroupRoles[*b.GroupID].Rank() {
			p.GroupRoles[*b.GroupID] = b.Role
		}
	}
	return p
}

// clientIP is the TCP peer address. X-Forwarded-For is deliberately not
// trusted here: anyone can send it, so honoring it would let an attacker
// dodge the login rate limit. A trusted-proxy setting can come later.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// audit records an audit entry; failures are logged, not returned, so a
// hiccup in the audit table never blocks a login.
func (s *Service) audit(ctx context.Context, actor, action, target string, details any) {
	var raw json.RawMessage
	if details != nil {
		raw, _ = json.Marshal(details)
	}
	if err := s.store.Audit(ctx, model.AuditEntry{At: s.now(), Actor: actor, Action: action, Target: target, Details: raw}); err != nil {
		s.log.Error("audit", "action", action, "err", err)
	}
}

func userTarget(id int64) string { return fmt.Sprintf("user:%d", id) }
