// Package ad imports computers from Active Directory over LDAP.
//
// How it works: bind as a (read-only) service account, run a paged LDAP
// search for computer objects, and turn each into an importer.Candidate.
// Any authenticated domain user can read these attributes, so the bind
// account needs no special rights.
//
// Settings JSON (see docs/importing-servers.md):
//
//	{"url": "ldaps://dc1.corp.example.com",  // or ldap://dc1 with start_tls
//	 "start_tls": false,
//	 "ca_cert_pem": "",          // extra CA for the DC's certificate (internal PKI)
//	 "insecure": false,          // skip TLS verification (lab only)
//	 "allow_plaintext": false,   // permit ldap:// without TLS (lab only: sends the password in clear)
//	 "base_dn": "DC=corp,DC=example,DC=com",
//	 "ous": ["OU=Servers,DC=corp,DC=example,DC=com"],  // optional: search only these
//	 "filter": "",               // default: enabled computer objects
//	 "stale_days": 0,            // skip computers that have not logged on for N days
//	 "name_format": "short",     // short (CN, lower-case) | fqdn (dNSHostName)
//	 "ou_groups": "none",        // none | path ("Servers/Web") | leaf ("Web")
//	 "ou_tags": false,           // add tag "ou:<path>"
//	 "tags": []}                 // tags added to every candidate
//
// The bind account is a core credential (any kind with a password; the
// username can be DOMAIN\user, user@domain or a DN), so its password is
// sealed by the vault like every other secret.
package ad

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"

	"github.com/wilminator/patchwright/internal/importer"
)

func init() { importer.Register(importer.KindAD, Build) }

// DefaultFilter selects computer objects that are not disabled. The odd
// clause is a bitwise-AND match (LDAP_MATCHING_RULE_BIT_AND) on
// userAccountControl bit 2, ACCOUNTDISABLE.
const DefaultFilter = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

// PageSize is the paged-results size. AD's default MaxPageSize is 1000;
// asking for more just gets 1000, asking without paging stops at 1000
// results with "size limit exceeded".
const PageSize = 1000

// Attributes requested for each computer.
var Attributes = []string{"name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "distinguishedName", "objectGUID"}

// Settings is the source's settings JSON.
type Settings struct {
	URL       string `json:"url"`
	StartTLS  bool   `json:"start_tls,omitempty"`
	CACertPEM string `json:"ca_cert_pem,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	// DiscoverDCs treats the URL host as a domain name: the domain
	// controllers are looked up in DNS (_ldap._tcp.dc._msdcs.<domain>, or
	// the _sites record when Site is set) and tried one by one, each
	// verified under its own name.
	DiscoverDCs    bool     `json:"discover_dcs,omitempty"`
	Site           string   `json:"site,omitempty"`
	AllowPlaintext bool     `json:"allow_plaintext,omitempty"`
	BaseDN         string   `json:"base_dn"`
	OUs            []string `json:"ous,omitempty"`
	Filter         string   `json:"filter,omitempty"`
	StaleDays      int      `json:"stale_days,omitempty"`
	NameFormat     string   `json:"name_format,omitempty"`
	OUGroups       string   `json:"ou_groups,omitempty"`
	OUTags         bool     `json:"ou_tags,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	// AssumeOS ("linux" or "windows") is the OS family for computers whose
	// operatingSystem attribute is blank or unrecognised. Samba/winbind
	// joins often leave it empty; combine with a filter (or an OU) so only
	// the machines you mean get the assumption.
	AssumeOS string `json:"assume_os,omitempty"`
}

// Entry is one search result, already reduced to what mapping needs.
// Attribute names are lower-cased.
type Entry struct {
	DN    string
	Attrs map[string][]string
	GUID  []byte // objectGUID, raw 16 bytes
}

func (e Entry) get(name string) string {
	if v := e.Attrs[strings.ToLower(name)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// Searcher runs one page of a search. It is an interface so the paging
// and mapping logic can be tested without a domain controller.
type Searcher interface {
	// SearchPage returns one page and the cookie for the next; an empty
	// cookie means this was the last page.
	SearchPage(ctx context.Context, base, filter string, attrs []string, pageSize uint32, cookie []byte) ([]Entry, []byte, error)
	Close() error
}

// Dialer connects and binds.
type Dialer func(ctx context.Context, s Settings, username, password string) (Searcher, error)

// Source implements importer.Source.
type Source struct {
	settings Settings
	cred     func(ctx context.Context) (username, password string, err error)
	dial     Dialer
	now      func() time.Time
}

// Build is the importer.Builder for "ad".
func Build(_ context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s Settings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if cfg.CredentialID == nil {
		return nil, errors.New("ad: credential_id (bind account) is required")
	}
	credID := *cfg.CredentialID
	return New(s, func(ctx context.Context) (string, string, error) {
		if env.Credential == nil {
			return "", "", errors.New("ad: credentials unavailable")
		}
		c, sec, err := env.Credential(ctx, credID)
		if err != nil {
			return "", "", err
		}
		if sec.Password == "" {
			return "", "", fmt.Errorf("ad: credential %q has no password (simple bind needs one)", c.Name)
		}
		return c.Username, sec.Password, nil
	}, dialLDAP), nil
}

// New builds a Source with an explicit credential getter and dialer.
func New(s Settings, cred func(context.Context) (string, string, error), dial Dialer) *Source {
	return &Source{settings: s, cred: cred, dial: dial, now: time.Now}
}

// urlList splits settings.url into its server URLs: one or several,
// separated by white space or commas (host names contain neither).
func (s *Settings) urlList() []string {
	return strings.FieldsFunc(s.URL, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
}

func (s *Settings) validate() error {
	urls := s.urlList()
	if len(urls) == 0 {
		return errors.New("ad: settings.url is required (ldaps://dc.example.com or ldap://dc.example.com)")
	}
	if s.DiscoverDCs && len(urls) > 1 {
		return errors.New("ad: discover_dcs takes one URL, the domain name")
	}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return fmt.Errorf("ad: settings.url %q must look like ldaps://host[:port] or ldap://host[:port]", raw)
		}
		if u.Scheme == "ldaps" && s.StartTLS {
			return errors.New("ad: start_tls is for ldap:// URLs; ldaps:// is already encrypted")
		}
		if u.Scheme == "ldap" && !s.StartTLS && !s.AllowPlaintext {
			return errors.New("ad: ldap:// without start_tls sends the bind password in clear text; use ldaps://, start_tls, or allow_plaintext (lab only)")
		}
	}
	if s.AssumeOS != "" && s.AssumeOS != "linux" && s.AssumeOS != "windows" {
		return fmt.Errorf("ad: assume_os %q must be \"linux\", \"windows\" or empty", s.AssumeOS)
	}
	if s.BaseDN == "" && len(s.OUs) == 0 {
		return errors.New("ad: settings.base_dn is required")
	}
	for _, dn := range append([]string{s.BaseDN}, s.OUs...) {
		if dn == "" {
			continue
		}
		if _, err := ldap.ParseDN(dn); err != nil {
			return fmt.Errorf("ad: invalid DN %q: %v", dn, err)
		}
	}
	if s.Filter != "" {
		if _, err := ldap.CompileFilter(s.Filter); err != nil {
			return fmt.Errorf("ad: invalid filter: %v", err)
		}
	}
	if s.StaleDays < 0 {
		return errors.New("ad: stale_days must be >= 0")
	}
	switch s.NameFormat {
	case "", "short", "fqdn":
	default:
		return fmt.Errorf("ad: name_format %q must be short or fqdn", s.NameFormat)
	}
	switch s.OUGroups {
	case "", "none", "path", "leaf":
	default:
		return fmt.Errorf("ad: ou_groups %q must be none, path or leaf", s.OUGroups)
	}
	if s.CACertPEM != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(s.CACertPEM)) {
			return errors.New("ad: ca_cert_pem contains no PEM certificate")
		}
	}
	return nil
}

// Enumerate binds, searches every base, and maps the results.
func (s *Source) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	user, pass, err := s.cred(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.dial(ctx, s.settings, user, pass)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := s.settings.Filter
	if filter == "" {
		filter = DefaultFilter
	}
	bases := s.settings.OUs
	if len(bases) == 0 {
		bases = []string{s.settings.BaseDN}
	}
	var out []importer.Candidate
	for _, base := range bases {
		entries, err := SearchAll(ctx, conn, base, filter, Attributes, PageSize)
		if err != nil {
			return nil, fmt.Errorf("ad: search %s: %w", base, err)
		}
		for _, e := range entries {
			if c, ok := s.Map(e); ok {
				out = append(out, c)
			}
		}
	}
	return importer.FinishCandidates(importer.KindAD, out), nil
}

// SearchAll follows paged-results cookies until the server says done.
func SearchAll(ctx context.Context, conn Searcher, base, filter string, attrs []string, pageSize uint32) ([]Entry, error) {
	var all []Entry
	var cookie []byte
	for page := 0; ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, next, err := conn.SearchPage(ctx, base, filter, attrs, pageSize, cookie)
		if err != nil {
			return nil, err
		}
		all = append(all, entries...)
		if len(next) == 0 {
			return all, nil
		}
		if page > 10000 { // 10M objects: a server that never ends the cookie chain
			return nil, errors.New("paged search did not terminate")
		}
		cookie = next
	}
}

// Map turns one computer object into a candidate. ok=false means "skip"
// (stale by lastLogonTimestamp).
func (s *Source) Map(e Entry) (importer.Candidate, bool) {
	if s.settings.StaleDays > 0 {
		last := FileTime(e.get("lastLogonTimestamp"))
		// lastLogonTimestamp only replicates every 9-14 days, so it is
		// approximate; "never" (zero) counts as stale.
		if last.IsZero() || s.now().Sub(last) > time.Duration(s.settings.StaleDays)*24*time.Hour {
			return importer.Candidate{}, false
		}
	}
	cn := e.get("name")
	fqdn := strings.ToLower(e.get("dNSHostName"))
	c := importer.Candidate{
		Name:    strings.ToLower(cn),
		Address: fqdn,
	}
	if s.settings.NameFormat == "fqdn" && fqdn != "" {
		c.Name = fqdn
	}
	if c.Address == "" {
		c.Address = c.Name // no DNS name registered: hope the short name resolves
	}
	osName := strings.TrimSpace(e.get("operatingSystem") + " " + e.get("operatingSystemVersion"))
	c.OSName = osName
	c.OSFamily = OSFamily(e.get("operatingSystem"))
	if c.OSFamily == "" {
		c.OSFamily = s.settings.AssumeOS
	}
	if c.OSFamily != "" {
		c.Transports = importer.DefaultTransports(c.OSFamily)
	}
	c.SourceID = GUIDString(e.GUID)
	if c.SourceID == "" {
		c.SourceID = strings.ToLower(e.DN)
	}
	c.Tags = append(c.Tags, s.settings.Tags...)
	if path, leaf := OUPath(e.DN); path != "" {
		switch s.settings.OUGroups {
		case "path":
			c.Groups = []string{path}
		case "leaf":
			c.Groups = []string{leaf}
		}
		if s.settings.OUTags {
			c.Tags = append(c.Tags, "ou:"+path)
		}
	}
	return c, true
}

// linuxWords identify AD-joined Linux machines (SSSD/realmd/Centrify set
// operatingSystem to the distribution name; Samba/winbind joins say "Samba").
var linuxWords = []string{"linux", "ubuntu", "debian", "red hat", "rhel", "centos", "rocky", "alma", "oracle", "suse", "sles", "fedora", "amazon", "samba"}

// OSFamily maps AD's operatingSystem to linux / windows / "" (unknown,
// e.g. macOS or a NAS appliance).
func OSFamily(os string) string {
	l := strings.ToLower(os)
	if strings.Contains(l, "windows") {
		return "windows"
	}
	for _, w := range linuxWords {
		if strings.Contains(l, w) {
			return "linux"
		}
	}
	return ""
}

// FileTime parses an AD timestamp: 100-nanosecond intervals since
// 1601-01-01 UTC, as a decimal string. Zero, empty and garbage give the
// zero time.
func FileTime(v string) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601 -> 1970 in 100ns ticks
	if n < epochDiff {
		return time.Time{}
	}
	ticks := n - epochDiff
	return time.Unix(ticks/1e7, (ticks%1e7)*100).UTC()
}

// GUIDString formats objectGUID the way Windows shows it. The first three
// groups are little-endian on the wire, which is why this is not just hex.
func GUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// OUPath turns "CN=web01,OU=Web,OU=Servers,DC=corp,DC=com" into
// ("Servers/Web", "Web"): the containers above the object, outermost
// first, without the domain components.
func OUPath(dn string) (path, leaf string) {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 {
		return "", ""
	}
	var parts []string
	for _, rdn := range parsed.RDNs[1:] { // skip the object itself
		for _, a := range rdn.Attributes {
			t := strings.ToUpper(a.Type)
			if t == "OU" || t == "CN" {
				parts = append([]string{a.Value}, parts...)
			}
		}
	}
	if len(parts) == 0 {
		return "", ""
	}
	return strings.Join(parts, "/"), parts[len(parts)-1]
}

// ---- real LDAP ----

type ldapSearcher struct {
	conn *ldap.Conn
	stop func() bool // cancels the close-on-context-done hook
}

// dialLDAP connects, upgrades with StartTLS when asked, and binds.
func dialLDAP(ctx context.Context, s Settings, username, password string) (Searcher, error) {
	urls := s.urlList()
	if s.DiscoverDCs {
		var err error
		if urls, err = discoverDCs(ctx, s); err != nil {
			return nil, err
		}
	}
	var errs []error
	for _, u := range urls {
		sr, err := dialOne(ctx, s, u, username, password)
		if err == nil {
			return sr, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// maxDCAttempts bounds how many discovered controllers one run tries.
const maxDCAttempts = 5

// lookupSRV is replaced in tests.
var lookupSRV = net.DefaultResolver.LookupSRV

// discoverDCs returns ldaps/ldap URLs for the domain's controllers, in
// DNS priority/weight order. The port is the URL's, or 636 (389 with
// StartTLS or ldap://).
func discoverDCs(ctx context.Context, s Settings) ([]string, error) {
	first := ""
	if l := s.urlList(); len(l) > 0 {
		first = l[0]
	}
	u, err := url.Parse(first)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("ad: bad url %q", s.URL)
	}
	domain := u.Hostname()
	name := "dc._msdcs." + domain
	if s.Site != "" {
		name = s.Site + "._sites.dc._msdcs." + domain
	}
	_, recs, err := lookupSRV(ctx, "ldap", "tcp", name)
	if err != nil || len(recs) == 0 {
		return nil, fmt.Errorf("ad: no domain controllers found in DNS (_ldap._tcp.%s): %v", name, err)
	}
	port := u.Port()
	if port == "" {
		port = "636"
		if u.Scheme == "ldap" {
			port = "389"
		}
	}
	var out []string
	for _, r := range recs {
		host := strings.TrimSuffix(r.Target, ".")
		out = append(out, u.Scheme+"://"+net.JoinHostPort(host, port))
		if len(out) == maxDCAttempts {
			break
		}
	}
	return out, nil
}

// dialOne connects to one URL.
func dialOne(ctx context.Context, s Settings, rawURL, username, password string) (Searcher, error) {
	u, _ := url.Parse(rawURL)
	tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if s.Insecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // admin opted in, lab only
	}
	if s.CACertPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(s.CACertPEM))
		tlsCfg.RootCAs = pool
	}
	conn, err := ldap.DialURL(rawURL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("ad: connect %s: %w", u.Host, err)
	}
	conn.SetTimeout(60 * time.Second)
	// go-ldap has no context support; closing the connection is how we
	// abort a search when the caller gives up.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	if s.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			stop()
			conn.Close()
			return nil, fmt.Errorf("ad: starttls: %w", err)
		}
	}
	if err := conn.Bind(username, password); err != nil {
		stop()
		conn.Close()
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, errors.New("ad: bind failed: invalid credentials")
		}
		return nil, fmt.Errorf("ad: bind: %w", err)
	}
	return &ldapSearcher{conn: conn, stop: stop}, nil
}

func (l *ldapSearcher) SearchPage(_ context.Context, base, filter string, attrs []string, pageSize uint32, cookie []byte) ([]Entry, []byte, error) {
	paging := ldap.NewControlPaging(pageSize)
	if len(cookie) > 0 {
		paging.SetCookie(cookie)
	}
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, attrs, []ldap.Control{paging})
	res, err := l.conn.Search(req)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		en := Entry{DN: e.DN, Attrs: map[string][]string{}}
		for _, a := range e.Attributes {
			if strings.EqualFold(a.Name, "objectGUID") {
				if len(a.ByteValues) > 0 {
					en.GUID = a.ByteValues[0]
				}
				continue
			}
			en.Attrs[strings.ToLower(a.Name)] = a.Values
		}
		out = append(out, en)
	}
	var next []byte
	if c, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok {
		next = c.Cookie
	}
	return out, next, nil
}

func (l *ldapSearcher) Close() error {
	l.stop()
	return l.conn.Close()
}
