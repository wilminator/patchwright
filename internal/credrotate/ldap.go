package credrotate

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/wilminator/patchwright/internal/gmsa"
)

// Session is one connection to a domain controller. The real one speaks
// LDAP; tests use a fake, because no test environment here has AD.
type Session interface {
	// Inspect finds the account and reads what preflight needs. An
	// anonymous session (an account that must change its password cannot
	// sign in) cannot inspect: it returns the configured DN and MustChange.
	Inspect(ctx context.Context, id Identity) (Account, error)
	// ChangePassword replaces oldPW with newPW in one request (delete the
	// old unicodePwd value, add the new one), as the account itself.
	ChangePassword(ctx context.Context, dn, oldPW, newPW string) error
	// Verify signs in again on the same connection, so the check is against
	// the same domain controller that took the change.
	Verify(ctx context.Context, bindName, password string) error
	Close() error
}

// Dialer opens a Session. With anonymous true it connects without binding.
type Dialer func(ctx context.Context, c gmsa.Conn, bindName, password string, anonymous bool, knownDN string) (Session, error)

// Errors that decide what happens next.
var (
	// ErrBadPassword: the domain controller refused the stored password.
	// Retrying could lock the account out, so the rotator never does.
	ErrBadPassword = errors.New("the domain controller refused the stored password")
	// ErrMustChange: the account must change its password at next logon, so
	// it cannot sign in until it has.
	ErrMustChange = errors.New("the account must change its password before it can sign in")
	// ErrPolicy: the domain controller refused the change for a policy
	// reason (minimum age, history, length or complexity).
	ErrPolicy = errors.New("the password change was refused by the domain password policy")
	// ErrDenied: the account is not allowed to change its own password.
	ErrDenied = errors.New("the account is not allowed to change its own password")
)

// ClassifyBind turns a failed sign-in into ErrBadPassword or ErrMustChange.
// Active Directory puts a sub-code in the text: 773 means the password must
// change; 775 locked out; 52e a wrong password.
func ClassifyBind(err error) error {
	var ic *gmsa.InvalidCredentialsError
	if !errors.As(err, &ic) {
		return err
	}
	switch {
	case strings.Contains(ic.Detail, "data 773"):
		return fmt.Errorf("%w (LDAP %s)", ErrMustChange, ic.Detail)
	case strings.Contains(ic.Detail, "data 775"):
		return fmt.Errorf("the account is locked out (LDAP %s): %w", ic.Detail, ErrBadPassword)
	default:
		return fmt.Errorf("%w (LDAP %s)", ErrBadPassword, ic.Detail)
	}
}

type ldapSession struct {
	conn   *ldap.Conn
	stop   func() bool
	dn     string
	baseDN string
	anon   bool
}

// DialLDAP is the real Dialer.
func DialLDAP(ctx context.Context, c gmsa.Conn, bindName, password string, anonymous bool, knownDN string) (Session, error) {
	var (
		conn *ldap.Conn
		stop func() bool
		err  error
	)
	if anonymous {
		conn, stop, err = gmsa.DialRawAnonymous(ctx, c)
	} else {
		conn, stop, err = gmsa.DialRaw(ctx, c, bindName, password)
	}
	if err != nil {
		return nil, ClassifyBind(err)
	}
	return &ldapSession{conn: conn, stop: stop, dn: knownDN, anon: anonymous}, nil
}

func (s *ldapSession) Close() error { s.stop(); return s.conn.Close() }

func (s *ldapSession) Inspect(_ context.Context, id Identity) (Account, error) {
	if s.anon {
		if s.dn == "" {
			return Account{}, errors.New("the account must change its password, so Patchwright cannot look it up: enter the account's distinguishedName in the rotation settings")
		}
		return Account{DN: s.dn, MustChange: true}, nil
	}
	root, err := s.conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext"}, nil))
	if err != nil || len(root.Entries) == 0 {
		return Account{}, fmt.Errorf("read rootDSE: %w", orNoEntries(err))
	}
	s.baseDN = root.Entries[0].GetAttributeValue("defaultNamingContext")
	if s.baseDN == "" {
		return Account{}, errors.New("this directory did not report an Active Directory naming context, so it is not Active Directory (or Samba AD). Password rotation supports only those today; change this account's password in the directory itself")
	}
	attrs := []string{"distinguishedName", "userAccountControl", "pwdLastSet", "msDS-ResultantPSO", "nTSecurityDescriptor"}
	res, err := s.conn.Search(ldap.NewSearchRequest(s.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false,
		id.Filter(), attrs, []ldap.Control{ldap.NewControlMicrosoftSDFlags()}))
	if err != nil {
		return Account{}, fmt.Errorf("find the account: %w", err)
	}
	if len(res.Entries) != 1 {
		return Account{}, fmt.Errorf("find the account: %d matches for %s (expected exactly one)", len(res.Entries), id.Filter())
	}
	e := res.Entries[0]
	a := Account{DN: e.DN}
	uac, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	a.Disabled = uac&uacDisabled != 0
	pls := FileTime(e.GetAttributeValue("pwdLastSet"))
	if e.GetAttributeValue("pwdLastSet") == "0" {
		a.MustChange = true
	}
	a.PwdLastSet = pls
	if sd := e.GetRawAttributeValue("nTSecurityDescriptor"); len(sd) > 0 {
		if cc, err := CannotChangePassword(sd); err == nil {
			a.CannotChange, a.CannotChangeKnown = cc, true
		}
	}
	// Domain policy, or the fine-grained policy that applies to the account.
	s.readPolicy(&a, e.GetAttributeValue("msDS-ResultantPSO"))
	return a, nil
}

func orNoEntries(err error) error {
	if err == nil {
		return errors.New("no entries")
	}
	return err
}

func (s *ldapSession) readPolicy(a *Account, psoDN string) {
	if psoDN != "" {
		res, err := s.conn.Search(ldap.NewSearchRequest(psoDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)",
			[]string{"msDS-MinimumPasswordAge", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-PasswordComplexityEnabled"}, nil))
		if err == nil && len(res.Entries) == 1 {
			e := res.Entries[0]
			a.MinAge = Interval(e.GetAttributeValue("msDS-MinimumPasswordAge"))
			a.MinLength, _ = strconv.Atoi(e.GetAttributeValue("msDS-MinimumPasswordLength"))
			a.HistoryLength, _ = strconv.Atoi(e.GetAttributeValue("msDS-PasswordHistoryLength"))
			a.ComplexityRequired = strings.EqualFold(e.GetAttributeValue("msDS-PasswordComplexityEnabled"), "TRUE")
			a.HasPolicyDetails, a.PolicyFromPSO = true, true
			return
		}
	}
	res, err := s.conn.Search(ldap.NewSearchRequest(s.baseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)",
		[]string{"minPwdAge", "minPwdLength", "pwdHistoryLength", "pwdProperties"}, nil))
	if err != nil || len(res.Entries) != 1 {
		return
	}
	e := res.Entries[0]
	a.MinAge = Interval(e.GetAttributeValue("minPwdAge"))
	a.MinLength, _ = strconv.Atoi(e.GetAttributeValue("minPwdLength"))
	a.HistoryLength, _ = strconv.Atoi(e.GetAttributeValue("pwdHistoryLength"))
	props, _ := strconv.Atoi(e.GetAttributeValue("pwdProperties"))
	a.ComplexityRequired = props&1 != 0
	a.HasPolicyDetails = true
}

func (s *ldapSession) ChangePassword(_ context.Context, dn, oldPW, newPW string) error {
	req := ldap.NewModifyRequest(dn, nil)
	req.Delete("unicodePwd", []string{EncodePassword(oldPW)})
	req.Add("unicodePwd", []string{EncodePassword(newPW)})
	err := s.conn.Modify(req)
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultConstraintViolation, ldap.LDAPResultUnwillingToPerform:
			return fmt.Errorf("%w: %s", ErrPolicy, le.Error())
		case ldap.LDAPResultInsufficientAccessRights:
			return fmt.Errorf("%w: %s", ErrDenied, le.Error())
		case ldap.LDAPResultInvalidCredentials:
			return fmt.Errorf("%w: %s", ErrBadPassword, le.Error())
		}
	}
	return err
}

func (s *ldapSession) Verify(_ context.Context, bindName, password string) error {
	if err := s.conn.Bind(bindName, password); err != nil {
		return err
	}
	return nil
}
