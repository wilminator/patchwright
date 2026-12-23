package gmsa

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Directory is the handful of LDAP operations provisioning needs. The real
// one talks to a domain controller; tests use an in-memory fake, because no
// test environment here has Active Directory.
type Directory interface {
	// Search returns entries; scope is ScopeBase, ScopeOne or ScopeSub.
	Search(ctx context.Context, base string, scope int, filter string, attrs []string) ([]Entry, error)
	// Add creates an object. attrs values are raw (binary values allowed).
	Add(ctx context.Context, dn string, attrs map[string][][]byte) error
	// Modify applies one operation to one attribute.
	Modify(ctx context.Context, dn string, op ModOp, attr string, vals [][]byte) error
	// Delete removes a leaf object.
	Delete(ctx context.Context, dn string) error
	Close() error
}

// Search scopes (the LDAP values).
const (
	ScopeBase = 0
	ScopeOne  = 1
	ScopeSub  = 2
)

// ModOp is an LDAP modify operation.
type ModOp int

// Modify operations.
const (
	ModAdd ModOp = iota
	ModDelete
	ModReplace
)

// Entry is one search result. Attribute names are lower-cased; values are
// raw bytes (SIDs and security descriptors are binary).
type Entry struct {
	DN    string
	Attrs map[string][][]byte
}

// Get returns the first value of attr as a string.
func (e Entry) Get(attr string) string {
	if v := e.Attrs[strings.ToLower(attr)]; len(v) > 0 {
		return string(v[0])
	}
	return ""
}

// Raw returns the first value of attr.
func (e Entry) Raw(attr string) []byte {
	if v := e.Attrs[strings.ToLower(attr)]; len(v) > 0 {
		return v[0]
	}
	return nil
}

// Values returns every value of attr as strings.
func (e Entry) Values(attr string) []string {
	var out []string
	for _, v := range e.Attrs[strings.ToLower(attr)] {
		out = append(out, string(v))
	}
	return out
}

// LDAP result codes we react to (RFC 4511 plus AD's habits).
const (
	CodeNoSuchAttribute        = 16 // delete a value that is not there
	CodeAttributeOrValueExists = 20
	CodeNoSuchObject           = 32
	CodeInsufficientAccess     = 50
	CodeUnwillingToPerform     = 53 // AD: removing a member who is not one
	CodeEntryAlreadyExists     = 68 // AD: adding a member who already is one
)

// CodeError is an LDAP failure with its result code.
type CodeError struct {
	Code uint16
	Msg  string
}

func (e *CodeError) Error() string { return fmt.Sprintf("LDAP result %d: %s", e.Code, e.Msg) }

// IsCode reports whether err is an LDAP failure with one of codes.
func IsCode(err error, codes ...uint16) bool {
	var ce *CodeError
	if !errors.As(err, &ce) {
		return false
	}
	for _, c := range codes {
		if ce.Code == c {
			return true
		}
	}
	return false
}

// Conn is how to reach a domain controller. Same rules as the AD import
// source (docs/importing-servers.md): encrypted unless explicitly allowed.
type Conn struct {
	URL            string `json:"url"`
	StartTLS       bool   `json:"start_tls,omitempty"`
	CACertPEM      string `json:"ca_cert_pem,omitempty"`
	Insecure       bool   `json:"insecure,omitempty"`
	AllowPlaintext bool   `json:"allow_plaintext,omitempty"`
}

// Validate checks the connection settings.
func (c Conn) Validate() error {
	if c.URL == "" {
		return errors.New("ldap.url is required (ldaps://dc.example.com)")
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return fmt.Errorf("ldap.url %q must look like ldaps://host[:port] or ldap://host[:port]", c.URL)
	}
	if u.Scheme == "ldaps" && c.StartTLS {
		return errors.New("ldap.start_tls is for ldap:// URLs; ldaps:// is already encrypted")
	}
	if u.Scheme == "ldap" && !c.StartTLS && !c.AllowPlaintext {
		return errors.New("ldap:// without start_tls sends the bind password in clear text; use ldaps://, start_tls, or allow_plaintext (lab only)")
	}
	if c.CACertPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACertPEM)) {
		return errors.New("ldap.ca_cert_pem contains no PEM certificate")
	}
	return nil
}

// Dialer connects and binds.
type Dialer func(ctx context.Context, c Conn, username, password string) (Directory, error)

// DialLDAP is the real Dialer.
func DialLDAP(ctx context.Context, c Conn, username, password string) (Directory, error) {
	conn, stop, err := DialRaw(ctx, c, username, password)
	if err != nil {
		return nil, err
	}
	return &ldapDir{conn: conn, stop: stop}, nil
}

// DialRaw connects and binds, and returns the go-ldap connection for
// callers that need operations Directory does not offer (credential
// rotation changes unicodePwd with one delete+add request and then binds
// again on the same connection). stop must be called before Close; it
// detaches the context watcher.
func DialRaw(ctx context.Context, c Conn, username, password string) (*ldap.Conn, func() bool, error) {
	return dialRaw(ctx, c, username, password, true)
}

// DialRawAnonymous connects over TLS without binding. Active Directory lets
// an unbound connection change a password when the old one is supplied,
// which is the only way in for an account that "must change password at
// next logon" (its simple bind is refused with data 773).
func DialRawAnonymous(ctx context.Context, c Conn) (*ldap.Conn, func() bool, error) {
	return dialRaw(ctx, c, "", "", false)
}

// InvalidCredentialsError is a refused bind. Detail carries the server's
// text, which for Active Directory holds a sub-code such as "data 773"
// (password must change) or "data 775" (locked out).
type InvalidCredentialsError struct{ Detail string }

func (e *InvalidCredentialsError) Error() string { return "bind failed: invalid credentials" }

func dialRaw(ctx context.Context, c Conn, username, password string, bind bool) (*ldap.Conn, func() bool, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, nil, err
	}
	tlsCfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if c.Insecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // admin opted in, lab only
	}
	if c.CACertPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(c.CACertPEM))
		tlsCfg.RootCAs = pool
	}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, nil, fmt.Errorf("connect %s: %w", u.Host, err)
	}
	conn.SetTimeout(60 * time.Second)
	// go-ldap has no context support: closing the connection aborts.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	fail := func(err error) (*ldap.Conn, func() bool, error) { stop(); conn.Close(); return nil, nil, err }
	if c.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			return fail(fmt.Errorf("starttls: %w", err))
		}
	}
	if !bind {
		return conn, stop, nil
	}
	if err := conn.Bind(username, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return fail(&InvalidCredentialsError{Detail: err.Error()})
		}
		return fail(fmt.Errorf("bind: %w", err))
	}
	return conn, stop, nil
}

type ldapDir struct {
	conn *ldap.Conn
	stop func() bool
}

func wrapErr(err error) error {
	var le *ldap.Error
	if errors.As(err, &le) {
		msg := ldap.LDAPResultCodeMap[le.ResultCode]
		if le.Err != nil {
			msg = le.Err.Error()
		}
		return &CodeError{Code: le.ResultCode, Msg: msg}
	}
	return err
}

func (l *ldapDir) Search(_ context.Context, base string, scope int, filter string, attrs []string) ([]Entry, error) {
	req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	// Paging keeps us under AD's MaxPageSize (1000) for big groups.
	res, err := l.conn.SearchWithPaging(req, 500)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, nil // base is gone: "nothing found" for our callers
		}
		return nil, wrapErr(err)
	}
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		en := Entry{DN: e.DN, Attrs: map[string][][]byte{}}
		for _, a := range e.Attributes {
			en.Attrs[strings.ToLower(a.Name)] = a.ByteValues
		}
		out = append(out, en)
	}
	return out, nil
}

func strs(vals [][]byte) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return out
}

func (l *ldapDir) Add(_ context.Context, dn string, attrs map[string][][]byte) error {
	req := ldap.NewAddRequest(dn, nil)
	for k, v := range attrs {
		req.Attribute(k, strs(v))
	}
	return wrapErr(l.conn.Add(req))
}

func (l *ldapDir) Modify(_ context.Context, dn string, op ModOp, attr string, vals [][]byte) error {
	req := ldap.NewModifyRequest(dn, nil)
	switch op {
	case ModAdd:
		req.Add(attr, strs(vals))
	case ModDelete:
		req.Delete(attr, strs(vals))
	case ModReplace:
		req.Replace(attr, strs(vals))
	}
	return wrapErr(l.conn.Modify(req))
}

func (l *ldapDir) Delete(_ context.Context, dn string) error {
	return wrapErr(l.conn.Del(ldap.NewDelRequest(dn, nil)))
}

func (l *ldapDir) Close() error {
	l.stop()
	return l.conn.Close()
}
