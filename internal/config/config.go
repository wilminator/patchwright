// Package config loads Patchwright's settings (docs/decisions.md #9):
// an optional YAML file, then environment variables, which always win.
//
// # Why both?
//
// A file is pleasant for settings that rarely change and are not secret
// (listen addresses, OIDC issuer). Environment variables are what Docker
// Compose and Kubernetes make easy, and they let one image run anywhere.
//
// # Secrets: X and X_FILE
//
// Every environment variable X can instead be given as X_FILE, naming a file
// whose contents are the value (a trailing newline is trimmed). That is how
// Docker and Kubernetes secrets work: they appear as files under
// /run/secrets, so the secret never shows in `docker inspect` or a process
// listing the way a plain environment variable does.
//
// For the secrets the compose file ships, the file is also looked for at a
// default path (/run/secrets/<name>) when neither X nor X_FILE is set, so a
// compose deployment needs no extra variables at all.
package config

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/wilminator/patchwright/internal/vault"
	"github.com/wilminator/patchwright/internal/vault/kms"
)

// SecretsDir is where Docker mounts secrets.
const SecretsDir = "/run/secrets"

// DefaultConfigPath is read when PATCHWRIGHT_CONFIG is unset. A missing file
// is fine: every setting has a default or an environment variable.
const DefaultConfigPath = "/etc/patchwright/config.yaml"

// Config is every setting the binary needs. YAML keys are shown in tags;
// the environment variable for each is documented on the field.
type Config struct {
	// PATCHWRIGHT_DATABASE_URL. If empty, it is built from the Database
	// parts below (see DatabaseURL).
	DatabaseURL string   `yaml:"database_url"`
	Database    Database `yaml:"database"`

	// PATCHWRIGHT_LISTEN, default ":8444". UI + REST API, HTTPS only.
	Listen string `yaml:"listen"`
	// PATCHWRIGHT_PUBLIC_URL, e.g. https://patch.example.com. Used for the
	// OIDC redirect URL and in agent install commands (download base URL).
	PublicURL string `yaml:"public_url"`
	// PATCHWRIGHT_TLS_CERT_FILE / PATCHWRIGHT_TLS_KEY_FILE: the certificate
	// the UI/API serves. Unset: a self-signed one is generated in TLSDir.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	// PATCHWRIGHT_TLS_DIR, default /var/lib/patchwright/tls: where the
	// generated self-signed certificate (tls.crt, tls.key) is kept.
	TLSDir string `yaml:"tls_dir"`

	Gateway Gateway `yaml:"gateway"`

	// PATCHWRIGHT_WORKERS, default 10: jobs one worker process runs at once.
	Workers int `yaml:"workers"`
	// PATCHWRIGHT_REBOOT_TIMEOUT / PATCHWRIGHT_REBOOT_TIMEOUT_WINDOWS: how
	// long a reboot job waits for a server to come back, e.g. "90m". Empty
	// means 15m for Linux and 60m for Windows; setting only the first one
	// applies it to both.
	RebootTimeoutRaw        string        `yaml:"reboot_timeout"`
	RebootTimeoutWindowsRaw string        `yaml:"reboot_timeout_windows"`
	RebootTimeout           time.Duration `yaml:"-"`
	RebootTimeoutWindows    time.Duration `yaml:"-"`
	// PATCHWRIGHT_ARTIFACT_DIR, default /var/lib/patchwright/artifacts.
	ArtifactDir string `yaml:"artifact_dir"`
	// PATCHWRIGHT_PATCH_CACHE_MAX_MB, default 20480: size limit of the patch
	// cache of baseline package files (kept in the artifact directory).
	PatchCacheMaxMB int `yaml:"patch_cache_max_mb"`
	// PATCHWRIGHT_PATCH_CACHE_KEEP_REVISIONS, default 5: how many of each
	// baseline's newest revisions keep their cached files.
	PatchCacheKeepRevisions int `yaml:"patch_cache_keep_revisions"`
	// PATCHWRIGHT_AGENT_DOWNLOAD_DIR, default /opt/patchwright/agents:
	// agent binaries (+ .sha256) served at /agent/v1/download/{os}/{arch}.
	AgentDownloadDir string `yaml:"agent_download_dir"`
	// PATCHWRIGHT_ALLOW_UNSIGNED_AGENTS (default false): push agent
	// binaries that have no Sigstore bundle. For local builds; official
	// images are signed. Agents still refuse unsigned updates unless they
	// were installed with --allow-unsigned-updates.
	AllowUnsignedAgents bool `yaml:"allow_unsigned_agents"`
	// PATCHWRIGHT_LOG_LEVEL: debug, info (default), warn, error.
	LogLevel string `yaml:"log_level"`

	OIDC OIDC `yaml:"oidc"`

	// PATCHWRIGHT_KRB5_CONF: path of a krb5.conf for winrm_kerberos
	// credentials, e.g. a Docker config or bind mount. Not secret. Empty
	// means use /etc/krb5.conf if it exists, otherwise generate one per
	// realm that finds domain controllers through DNS SRV records.
	Krb5Conf string `yaml:"krb5_conf"`

	// KMS (enterprise): when KMS.Provider is set, data keys are wrapped by
	// a key in HashiCorp Vault/OpenBao Transit, AWS KMS or Azure Key
	// Vault instead of the local master key (decisions.md #12, #32;
	// docs/maintenance/keys-and-rotation.md).
	KMS kms.Settings `yaml:"kms"`

	// The secrets below are deliberately not read from YAML: a config file
	// tends to be copied around, committed and backed up; keys should not
	// travel with it. They come only from the environment or secret files.

	// PATCHWRIGHT_MASTER_KEY(_FILE), default file
	// /run/secrets/patchwright_master_key. Wraps every new data key.
	MasterKey []byte `yaml:"-"`
	// PATCHWRIGHT_MASTER_KEY_PREVIOUS(_FILE), default file
	// /run/secrets/patchwright_master_key_previous. Optional; only used to
	// unwrap during a key rotation.
	PreviousMasterKey []byte `yaml:"-"`
	// PATCHWRIGHT_COOKIE_KEY(_FILE), default file
	// /run/secrets/patchwright_cookie_key: 32 bytes, base64.
	CookieKey []byte `yaml:"-"`
	// CertDeployToken (PATCHWRIGHT_CERT_DEPLOY_TOKEN / Docker secret
	// patchwright_cert_deploy_token) lets a CA's own deployment tool install
	// the web certificate through POST /api/v1/tls/certificate. Empty
	// disables that endpoint.
	CertDeployToken string `yaml:"-"`
	// PATCHWRIGHT_ADMIN_PASSWORD(_FILE), default file
	// /run/secrets/patchwright_admin_password. Only used to create the
	// first admin when the database has no users.
	AdminPassword string `yaml:"-"`
	// GITHUB_TOKEN(_FILE): raises the GitHub API rate limit for catalog
	// "latest version" lookups.
	GitHubToken string `yaml:"-"`
	// PATCHWRIGHT_MICROSOFT_CATALOG_URL: base URL of the Microsoft Update
	// Catalog, default https://www.catalog.update.microsoft.com. Only
	// changed for tests or an internal mirror/proxy of the catalog.
	MicrosoftCatalogURL string `yaml:"microsoft_catalog_url"`
	// PATCHWRIGHT_NVD_API_KEY(_FILE): optional NVD API key; raises the rate
	// limit of the CVE feed from 5 to 50 requests per 30 seconds.
	NVDAPIKey string `yaml:"-"`
	// PATCHWRIGHT_NVD_URL / PATCHWRIGHT_KEV_URL: where the CVE feed is read
	// from. Defaults are NVD's API 2.0 and CISA's catalog; change them to
	// point at an internal mirror.
	NVDURL string `yaml:"nvd_url"`
	KEVURL string `yaml:"kev_url"`

	// Warnings collected while loading (e.g. "no cookie key"), logged by the
	// caller once a logger exists.
	Warnings []string `yaml:"-"`
}

// Database holds the parts used to build the URL when DatabaseURL is not
// set. This exists so the password can come from a Docker secret file
// (PATCHWRIGHT_DATABASE_PASSWORD_FILE) that Postgres reads too, instead of
// being repeated inside a URL.
type Database struct {
	Host     string `yaml:"host"`    // PATCHWRIGHT_DATABASE_HOST, default "postgres"
	Port     int    `yaml:"port"`    // PATCHWRIGHT_DATABASE_PORT, default 5432
	User     string `yaml:"user"`    // PATCHWRIGHT_DATABASE_USER, default "patchwright"
	Name     string `yaml:"name"`    // PATCHWRIGHT_DATABASE_NAME, default "patchwright"
	SSLMode  string `yaml:"sslmode"` // PATCHWRIGHT_DATABASE_SSLMODE, default "disable"
	Password string `yaml:"-"`       // PATCHWRIGHT_DATABASE_PASSWORD(_FILE), default file /run/secrets/patchwright_db_password
}

// Gateway is the agent gateway's settings.
type Gateway struct {
	// PATCHWRIGHT_GATEWAY_LISTEN, default ":8443".
	Listen string `yaml:"listen"`
	// PATCHWRIGHT_GATEWAY_PUBLIC_ADDR: host:port agents dial, or a
	// comma-separated list of them, primary first, the rest fallbacks
	// ("pw.example.com:8443,10.0.0.5:8443"). Every host goes into the
	// gateway's TLS certificate. Defaults to the PublicURL host with the
	// listen port. An entry may also be "srv:<domain>" (DNS SRV discovery,
	// resolved by the agents). Once an admin saves a list on the Agents page, the
	// stored list wins over this setting (docs/agent.md).
	PublicAddr string `yaml:"public_addr"`
	// PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY: lifetime of agent client
	// certificates, as a Go duration ("2160h") or days ("90d"). Default
	// 90d. Agents renew when a third of it (at most 30 days) is left.
	AgentCertValidityRaw string `yaml:"agent_cert_validity"`
	// PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE: how long after its
	// certificate expired an agent may still renew it by proving it holds
	// the key, e.g. after being switched off for months. Default 180d;
	// "0" or "off" disables it (such agents must be re-enrolled).
	ExpiredCertGraceRaw string `yaml:"expired_cert_grace"`

	// Parsed forms of the two settings above, filled in by LoadFrom.
	// ExpiredCertGrace is negative when disabled.
	AgentCertValidity time.Duration `yaml:"-"`
	ExpiredCertGrace  time.Duration `yaml:"-"`
}

// PublicAddrs splits PublicAddr into its addresses (primary first).
func (g Gateway) PublicAddrs() []string {
	var out []string
	for _, p := range strings.Split(g.PublicAddr, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// OIDC configures single sign-on. Disabled while Issuer is empty.
type OIDC struct {
	Issuer       string `yaml:"issuer"`       // PATCHWRIGHT_OIDC_ISSUER
	ClientID     string `yaml:"client_id"`    // PATCHWRIGHT_OIDC_CLIENT_ID
	ClientSecret string `yaml:"-"`            // PATCHWRIGHT_OIDC_CLIENT_SECRET(_FILE)
	RoleClaim    string `yaml:"role_claim"`   // PATCHWRIGHT_OIDC_ROLE_CLAIM, default "groups"
	DisplayName  string `yaml:"display_name"` // PATCHWRIGHT_OIDC_DISPLAY_NAME, default "SSO"
}

// Env is the environment lookup; tests replace it.
type Env func(string) (string, bool)

// Load reads the YAML file named by PATCHWRIGHT_CONFIG (or the default
// path, if it exists) and applies environment overrides.
func Load() (*Config, error) { return LoadFrom(os.LookupEnv) }

// LoadFrom is Load with an explicit environment, for tests.
func LoadFrom(env Env) (*Config, error) {
	c := &Config{}
	path, explicit := env("PATCHWRIGHT_CONFIG")
	if !explicit || path == "" {
		path = DefaultConfigPath
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	} else if explicit && path != "" {
		// A file the operator named must exist; the default one may not.
		return nil, fmt.Errorf("config: %w", err)
	}

	l := loader{env: env}
	l.str(&c.DatabaseURL, "PATCHWRIGHT_DATABASE_URL", "")
	l.str(&c.Database.Host, "PATCHWRIGHT_DATABASE_HOST", "")
	l.int(&c.Database.Port, "PATCHWRIGHT_DATABASE_PORT")
	l.str(&c.Database.User, "PATCHWRIGHT_DATABASE_USER", "")
	l.str(&c.Database.Name, "PATCHWRIGHT_DATABASE_NAME", "")
	l.str(&c.Database.SSLMode, "PATCHWRIGHT_DATABASE_SSLMODE", "")
	l.str(&c.Database.Password, "PATCHWRIGHT_DATABASE_PASSWORD", "patchwright_db_password")
	l.str(&c.Listen, "PATCHWRIGHT_LISTEN", "")
	l.str(&c.PublicURL, "PATCHWRIGHT_PUBLIC_URL", "")
	l.str(&c.TLSCertFile, "PATCHWRIGHT_TLS_CERT_FILE", "")
	l.str(&c.TLSKeyFile, "PATCHWRIGHT_TLS_KEY_FILE", "")
	l.str(&c.TLSDir, "PATCHWRIGHT_TLS_DIR", "")
	l.str(&c.Gateway.Listen, "PATCHWRIGHT_GATEWAY_LISTEN", "")
	l.str(&c.Gateway.PublicAddr, "PATCHWRIGHT_GATEWAY_PUBLIC_ADDR", "")
	l.str(&c.Gateway.AgentCertValidityRaw, "PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY", "")
	l.str(&c.Gateway.ExpiredCertGraceRaw, "PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE", "")
	l.int(&c.Workers, "PATCHWRIGHT_WORKERS")
	l.str(&c.RebootTimeoutRaw, "PATCHWRIGHT_REBOOT_TIMEOUT", "")
	l.str(&c.RebootTimeoutWindowsRaw, "PATCHWRIGHT_REBOOT_TIMEOUT_WINDOWS", "")
	l.str(&c.ArtifactDir, "PATCHWRIGHT_ARTIFACT_DIR", "")
	l.int(&c.PatchCacheMaxMB, "PATCHWRIGHT_PATCH_CACHE_MAX_MB")
	l.int(&c.PatchCacheKeepRevisions, "PATCHWRIGHT_PATCH_CACHE_KEEP_REVISIONS")
	l.str(&c.AgentDownloadDir, "PATCHWRIGHT_AGENT_DOWNLOAD_DIR", "")
	var unsignedRaw string
	l.str(&unsignedRaw, "PATCHWRIGHT_ALLOW_UNSIGNED_AGENTS", "")
	if v := strings.ToLower(strings.TrimSpace(unsignedRaw)); v == "true" || v == "1" || v == "yes" {
		c.AllowUnsignedAgents = true
	}
	l.str(&c.LogLevel, "PATCHWRIGHT_LOG_LEVEL", "")
	l.str(&c.Krb5Conf, "PATCHWRIGHT_KRB5_CONF", "")
	l.str(&c.OIDC.Issuer, "PATCHWRIGHT_OIDC_ISSUER", "")
	l.str(&c.OIDC.ClientID, "PATCHWRIGHT_OIDC_CLIENT_ID", "")
	l.str(&c.OIDC.ClientSecret, "PATCHWRIGHT_OIDC_CLIENT_SECRET", "")
	l.str(&c.OIDC.RoleClaim, "PATCHWRIGHT_OIDC_ROLE_CLAIM", "")
	l.str(&c.OIDC.DisplayName, "PATCHWRIGHT_OIDC_DISPLAY_NAME", "")
	l.str(&c.AdminPassword, "PATCHWRIGHT_ADMIN_PASSWORD", "patchwright_admin_password")
	l.str(&c.GitHubToken, "GITHUB_TOKEN", "")
	l.str(&c.MicrosoftCatalogURL, "PATCHWRIGHT_MICROSOFT_CATALOG_URL", "")
	l.str(&c.NVDAPIKey, "PATCHWRIGHT_NVD_API_KEY", "")
	l.str(&c.NVDURL, "PATCHWRIGHT_NVD_URL", "")
	l.str(&c.KEVURL, "PATCHWRIGHT_KEV_URL", "")

	l.str(&c.KMS.Provider, "PATCHWRIGHT_KMS", "")
	l.str(&c.KMS.Previous, "PATCHWRIGHT_KMS_PREVIOUS", "")
	l.str(&c.KMS.Transit.Address, "PATCHWRIGHT_KMS_TRANSIT_ADDR", "")
	l.str(&c.KMS.Transit.Mount, "PATCHWRIGHT_KMS_TRANSIT_MOUNT", "")
	l.str(&c.KMS.Transit.Key, "PATCHWRIGHT_KMS_TRANSIT_KEY", "")
	l.str(&c.KMS.Transit.Namespace, "PATCHWRIGHT_KMS_TRANSIT_NAMESPACE", "")
	l.str(&c.KMS.Transit.CACert, "PATCHWRIGHT_KMS_TRANSIT_CACERT", "")
	l.str(&c.KMS.Transit.AuthMount, "PATCHWRIGHT_KMS_TRANSIT_AUTH_MOUNT", "")
	l.str(&c.KMS.Transit.RoleID, "PATCHWRIGHT_KMS_TRANSIT_ROLE_ID", "")
	l.str(&c.KMS.Transit.Token, "PATCHWRIGHT_KMS_TRANSIT_TOKEN", "patchwright_kms_transit_token")
	l.str(&c.KMS.Transit.SecretID, "PATCHWRIGHT_KMS_TRANSIT_SECRET_ID", "patchwright_kms_transit_secret_id")
	l.str(&c.KMS.AWS.KeyID, "PATCHWRIGHT_KMS_AWS_KEY_ID", "")
	l.str(&c.KMS.AWS.Region, "PATCHWRIGHT_KMS_AWS_REGION", "")
	l.str(&c.KMS.AWS.Endpoint, "PATCHWRIGHT_KMS_AWS_ENDPOINT", "")
	l.str(&c.KMS.Azure.KeyURL, "PATCHWRIGHT_KMS_AZURE_KEY_URL", "")
	l.str(&c.KMS.Azure.Algorithm, "PATCHWRIGHT_KMS_AZURE_ALGORITHM", "")
	l.str(&c.KMS.Azure.TenantID, "PATCHWRIGHT_KMS_AZURE_TENANT_ID", "")
	l.str(&c.KMS.Azure.ClientID, "PATCHWRIGHT_KMS_AZURE_CLIENT_ID", "")
	l.str(&c.KMS.Azure.ClientSecret, "PATCHWRIGHT_KMS_AZURE_CLIENT_SECRET", "patchwright_kms_azure_client_secret")
	c.KMS.Transit.Token = strings.TrimSpace(c.KMS.Transit.Token)
	c.KMS.Transit.SecretID = strings.TrimSpace(c.KMS.Transit.SecretID)

	var mk, prev, ck string
	l.raw(&mk, "PATCHWRIGHT_MASTER_KEY", "patchwright_master_key")
	l.raw(&prev, "PATCHWRIGHT_MASTER_KEY_PREVIOUS", "patchwright_master_key_previous")
	l.raw(&ck, "PATCHWRIGHT_COOKIE_KEY", "patchwright_cookie_key")
	l.raw(&c.CertDeployToken, "PATCHWRIGHT_CERT_DEPLOY_TOKEN", "patchwright_cert_deploy_token")
	if l.err != nil {
		return nil, l.err
	}
	if err := c.KMS.Validate(); err != nil {
		return nil, err
	}
	if err := c.validateTLS(); err != nil {
		return nil, err
	}
	if c.CertDeployToken = strings.TrimSpace(c.CertDeployToken); c.CertDeployToken != "" && len(c.CertDeployToken) < 32 {
		return nil, errors.New("config: the certificate deploy token must be at least 32 characters (generate one with `patchwright gen-key`)")
	}
	var err error
	if strings.TrimSpace(mk) != "" {
		if c.MasterKey, err = vault.ParseMasterKey([]byte(mk), "PATCHWRIGHT_MASTER_KEY"); err != nil {
			return nil, err
		}
	}
	// The compose file always mounts a "previous key" secret so it never
	// fails on a missing file; outside a rotation it is empty, which means
	// "no previous key".
	if strings.TrimSpace(prev) != "" {
		if c.PreviousMasterKey, err = vault.ParseMasterKey([]byte(prev), "PATCHWRIGHT_MASTER_KEY_PREVIOUS"); err != nil {
			return nil, err
		}
	}
	if ck = strings.TrimSpace(ck); ck != "" {
		k, err := base64.StdEncoding.DecodeString(ck)
		if err != nil || len(k) != 32 {
			return nil, errors.New("config: PATCHWRIGHT_COOKIE_KEY must be base64 of 32 bytes (generate one with `patchwright gen-key`)")
		}
		c.CookieKey = k
	} else {
		c.Warnings = append(c.Warnings, "PATCHWRIGHT_COOKIE_KEY is not set: using a random key, so SSO logins in progress fail after a restart and multiple replicas cannot share logins")
	}

	if err := c.Gateway.parseDurations(); err != nil {
		return nil, err
	}
	if err := c.parseRebootTimeouts(); err != nil {
		return nil, err
	}
	c.applyDefaults()
	return c, nil
}

// parseDurations fills AgentCertValidity and ExpiredCertGrace. Zero means
// "use the gateway's default" (90 days, 180 days).
func (g *Gateway) parseDurations() error {
	if g.AgentCertValidityRaw != "" {
		d, err := ParseDays(g.AgentCertValidityRaw)
		if err != nil || d < time.Hour {
			return fmt.Errorf("config: PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY: want a duration of at least 1h like \"90d\" or \"2160h\", got %q", g.AgentCertValidityRaw)
		}
		g.AgentCertValidity = d
	}
	switch v := strings.TrimSpace(strings.ToLower(g.ExpiredCertGraceRaw)); v {
	case "":
	case "0", "off", "disabled":
		g.ExpiredCertGrace = -1
	default:
		d, err := ParseDays(v)
		if err != nil || d < 0 {
			return fmt.Errorf("config: PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE: want a duration like \"180d\" or \"off\", got %q", g.ExpiredCertGraceRaw)
		}
		g.ExpiredCertGrace = d
	}
	return nil
}

// ParseDays parses a Go duration ("36h", "90m") or a whole number of days
// ("90d"). Go's time.ParseDuration has no day unit because days are not
// always 24 hours (DST); for certificate lifetimes that does not matter,
// and "90d" is far easier to read than "2160h".
func ParseDays(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, err
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// GatewayAddrWarnings explains what is wrong with the gateway addresses
// for remote agents (unset, or pointing at localhost), or returns nil.
// isLoopback decides whether one address is local; the caller passes a
// check that may also consult DNS, which is fine for a start-up warning.
func (c *Config) GatewayAddrWarnings(isLoopback func(addr string) bool) []string {
	addrs := c.Gateway.PublicAddrs()
	if len(addrs) == 0 {
		return []string{"PATCHWRIGHT_GATEWAY_PUBLIC_ADDR and PATCHWRIGHT_PUBLIC_URL are not set: agents have no address to connect to, and install commands and agent deploys will be refused. Set PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=host:port (an address the managed machines can reach), or set the addresses on the Agents page"}
	}
	var out []string
	for _, a := range addrs {
		if isLoopback(a) {
			out = append(out, fmt.Sprintf("gateway address %s points at this machine (localhost/loopback): agents on other machines cannot reach it. Set PATCHWRIGHT_GATEWAY_PUBLIC_ADDR (or PATCHWRIGHT_PUBLIC_URL) to an address the managed machines can reach. Only an agent on this machine itself can use it", a))
		}
	}
	return out
}

func (c *Config) applyDefaults() {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&c.Listen, ":8444")
	def(&c.TLSDir, "/var/lib/patchwright/tls")
	def(&c.Gateway.Listen, ":8443")
	def(&c.ArtifactDir, "/var/lib/patchwright/artifacts")
	def(&c.AgentDownloadDir, "/opt/patchwright/agents")
	def(&c.LogLevel, "info")
	def(&c.Database.Host, "postgres")
	def(&c.Database.User, "patchwright")
	def(&c.Database.Name, "patchwright")
	def(&c.Database.SSLMode, "disable")
	if c.Krb5Conf == "" {
		if _, err := os.Stat("/etc/krb5.conf"); err == nil {
			c.Krb5Conf = "/etc/krb5.conf"
		}
	}
	if c.Database.Port == 0 {
		c.Database.Port = 5432
	}
	if c.PatchCacheMaxMB <= 0 {
		c.PatchCacheMaxMB = 20480
	}
	if c.PatchCacheKeepRevisions <= 0 {
		c.PatchCacheKeepRevisions = 5
	}
	if c.Workers <= 0 {
		c.Workers = 10
	}
	c.PublicURL = lowerURLAuthority(strings.TrimRight(c.PublicURL, "/"))
	if c.Gateway.PublicAddr == "" {
		if u, err := url.Parse(c.PublicURL); err == nil && u.Hostname() != "" {
			_, port, _ := net.SplitHostPort(c.Gateway.Listen)
			if port == "" {
				port = "8443"
			}
			c.Gateway.PublicAddr = net.JoinHostPort(u.Hostname(), port)
		}
	}
}

// lowerURLAuthority lower-cases the scheme and host of u (host names are
// case-insensitive, but an identity provider may compare the redirect URI
// built from PATCHWRIGHT_PUBLIC_URL as plain text against what a browser
// sends, and browsers lower-case the host). The path is left as written.
func lowerURLAuthority(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return u
	}
	rest := u[i+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	return strings.ToLower(u[:i]) + "://" + strings.ToLower(rest[:end]) + rest[end:]
}

// DSN returns the database connection string: PATCHWRIGHT_DATABASE_URL if
// set, otherwise one built from the Database parts. It is an error when
// neither a URL nor a password is available, because connecting to the
// compose Postgres without one would only fail later with a vaguer message.
func (c *Config) DSN() (string, error) {
	if c.DatabaseURL != "" {
		return c.DatabaseURL, nil
	}
	if c.Database.Password == "" {
		return "", errors.New("config: no database: set PATCHWRIGHT_DATABASE_URL, or PATCHWRIGHT_DATABASE_PASSWORD_FILE (plus _HOST/_USER/_NAME)")
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.Database.User, c.Database.Password),
		Host:     net.JoinHostPort(c.Database.Host, strconv.Itoa(c.Database.Port)),
		Path:     "/" + c.Database.Name,
		RawQuery: "sslmode=" + url.QueryEscape(c.Database.SSLMode),
	}
	return u.String(), nil
}

// validateTLS enforces HTTPS only: the public URL must be https://, and a
// certificate and key are given together or not at all.
func (c *Config) validateTLS() error {
	if c.PublicURL != "" && !strings.HasPrefix(strings.ToLower(c.PublicURL), "https://") {
		return fmt.Errorf("config: PATCHWRIGHT_PUBLIC_URL %q must start with https:// (Patchwright serves HTTPS only)", c.PublicURL)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("config: set both PATCHWRIGHT_TLS_CERT_FILE and PATCHWRIGHT_TLS_KEY_FILE, or neither (a self-signed certificate is then generated)")
	}
	return nil
}

// CookieSecure is always true: the UI is only served over HTTPS.
func (c *Config) CookieSecure() bool { return true }

// SlogLevel maps LogLevel to a slog.Level (unknown values mean info).
func (c *Config) SlogLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(c.LogLevel)); err != nil {
		return slog.LevelInfo
	}
	return l
}

// RequireMasterKey returns an error when neither a master key nor a KMS
// is configured. Patchwright refuses to start without one (decisions.md
// #12): generating one silently would make every stored secret unreadable
// after a restart.
func (c *Config) RequireMasterKey() error {
	if len(c.MasterKey) == 0 && !c.KMS.Enabled() {
		return errors.New("config: no master key: set PATCHWRIGHT_MASTER_KEY or PATCHWRIGHT_MASTER_KEY_FILE (or mount the patchwright_master_key secret); create one with `patchwright gen-key`")
	}
	return nil
}

// KeyRing builds the vault key ring.
//
// Without a KMS: current = master key, previous = previous master key.
// With a KMS: current = the KMS key; the master key and previous master
// key, if still configured, only unwrap (moving from a key file to a KMS).
// PATCHWRIGHT_KMS_PREVIOUS adds a second KMS that only unwraps. Each KMS
// is probed with a test wrap, so a misconfiguration stops the start.
func (c *Config) KeyRing(ctx context.Context) (*vault.KeyRing, error) {
	if err := c.RequireMasterKey(); err != nil {
		return nil, err
	}
	var (
		ring *vault.KeyRing
		err  error
	)
	if c.KMS.Enabled() {
		remote, err := kms.Open(ctx, c.KMS.Provider, c.KMS)
		if err != nil {
			return nil, err
		}
		ring, err = vault.NewRemoteKeyRing(remote, c.MasterKey, c.PreviousMasterKey)
		if err != nil {
			return nil, err
		}
	} else if ring, err = vault.NewKeyRing(c.MasterKey, c.PreviousMasterKey); err != nil {
		return nil, err
	}
	if c.KMS.Previous != "" {
		prev, err := kms.Open(ctx, c.KMS.Previous, c.KMS)
		if err != nil {
			return nil, fmt.Errorf("previous KMS: %w", err)
		}
		ring.AddPreviousRemote(prev)
	}
	return ring, nil
}

// loader applies one environment variable at a time and remembers the
// first error, so LoadFrom reads as a flat list.
type loader struct {
	env Env
	err error
}

// lookup returns X, else the contents of X_FILE, else the contents of
// /run/secrets/<secretName> if that file exists. ok is false when none is
// set, so YAML values are kept.
func (l *loader) lookup(name, secretName string) (string, bool) {
	if l.err != nil {
		return "", false
	}
	if v, ok := l.env(name); ok && v != "" {
		return v, true
	}
	if p, ok := l.env(name + "_FILE"); ok && p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			l.err = fmt.Errorf("config: %s_FILE: %w", name, err)
			return "", false
		}
		return string(b), true
	}
	if secretName != "" {
		if b, err := os.ReadFile(SecretsDir + "/" + secretName); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// str sets *dst with the trailing newline that editors and `echo` add
// trimmed (a password ending in "\n" would never match).
func (l *loader) str(dst *string, name, secretName string) {
	if v, ok := l.lookup(name, secretName); ok {
		*dst = strings.TrimRight(v, "\r\n")
	}
}

// raw sets *dst untrimmed: key files may hold 32 raw bytes, and a raw key
// could end in a byte that looks like a newline.
func (l *loader) raw(dst *string, name, secretName string) {
	if v, ok := l.lookup(name, secretName); ok {
		*dst = v
	}
}

func (l *loader) int(dst *int, name string) {
	v, ok := l.lookup(name, "")
	if !ok {
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		l.err = fmt.Errorf("config: %s: %w", name, err)
		return
	}
	*dst = n
}

func (c *Config) parseRebootTimeouts() error {
	for _, v := range []struct {
		name, raw string
		to        *time.Duration
	}{
		{"PATCHWRIGHT_REBOOT_TIMEOUT", c.RebootTimeoutRaw, &c.RebootTimeout},
		{"PATCHWRIGHT_REBOOT_TIMEOUT_WINDOWS", c.RebootTimeoutWindowsRaw, &c.RebootTimeoutWindows},
	} {
		if strings.TrimSpace(v.raw) == "" {
			continue
		}
		d, err := time.ParseDuration(strings.TrimSpace(v.raw))
		if err != nil || d < time.Minute {
			return fmt.Errorf("config: %s: want a duration of at least 1m like \"90m\", got %q", v.name, v.raw)
		}
		*v.to = d
	}
	return nil
}
