package credrotate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/wilminator/patchwright/internal/gmsa"
)

// This file holds the pure Active Directory knowledge: how a user name maps
// to an LDAP filter, how unicodePwd is encoded, how AD stores times, and how
// to tell from a security descriptor that "User cannot change password" is
// ticked. Everything here is testable without a domain controller.

// Identity is a domain account name split into its parts.
type Identity struct {
	// SAM is the sAMAccountName, set for DOMAIN\user names.
	SAM string
	// UPN is set for user@domain names.
	UPN string
	// Domain is the NetBIOS name (DOMAIN\user) or DNS name (user@domain).
	Domain string
}

// ParseIdentity splits a credential's username. Local accounts (no domain
// part) are not rotated here: only a domain controller can change a domain
// account's password, and the account has to be able to sign in to it.
func ParseIdentity(username string) (Identity, error) {
	u := strings.TrimSpace(username)
	if i := strings.Index(u, `\`); i > 0 && i < len(u)-1 {
		return Identity{Domain: u[:i], SAM: u[i+1:]}, nil
	}
	if i := strings.LastIndex(u, "@"); i > 0 && i < len(u)-1 {
		return Identity{Domain: u[i+1:], UPN: u}, nil
	}
	return Identity{}, fmt.Errorf("%q is not a domain account: rotation needs DOMAIN\\user or user@domain.example.com", username)
}

// Filter is the LDAP filter that finds the account object.
func (i Identity) Filter() string {
	if i.UPN != "" {
		return "(&(objectCategory=person)(objectClass=user)(userPrincipalName=" + escapeFilter(i.UPN) + "))"
	}
	return "(&(objectCategory=person)(objectClass=user)(sAMAccountName=" + escapeFilter(i.SAM) + "))"
}

// DefaultURL is where to connect when the settings name no domain
// controller: the DNS domain name resolves to the domain's controllers.
// Only user@dns.domain names can supply it.
func (i Identity) DefaultURL() string {
	if i.UPN != "" && strings.Contains(i.Domain, ".") {
		return "ldaps://" + i.Domain
	}
	return ""
}

func escapeFilter(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch c {
		case '\\', '*', '(', ')', 0:
			fmt.Fprintf(&b, `\%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// EncodePassword is the value AD wants in unicodePwd: the password in double
// quotes, as UTF-16LE.
func EncodePassword(pw string) string {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return string(b)
}

// FileTime parses an AD time attribute (100 ns ticks since 1601). Zero and
// "never" (0x7FFFFFFFFFFFFFFF) give the zero time.
func FileTime(v string) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 || n == 1<<63-1 {
		return time.Time{}
	}
	// FILETIME counts from 1601; Unix time from 1970 (11644473600 s later).
	return time.Unix(n/1e7-11644473600, (n%1e7)*100).UTC()
}

// Interval parses an AD interval attribute such as minPwdAge. AD stores a
// duration as a negative count of 100 ns ticks.
func Interval(v string) time.Duration {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n == 0 || n == -1<<63 {
		return 0
	}
	if n < 0 {
		n = -n
	}
	if n > int64(1<<62)/100 {
		return 0
	}
	return time.Duration(n) * 100
}

// Bits of userAccountControl that matter here.
const (
	uacDisabled = 0x2
)

// The User-Change-Password extended right. "User cannot change password"
// in the GUI adds deny entries for this right to Everyone and to SELF.
var guidChangePassword = [16]byte{0x53, 0x1a, 0x72, 0xab, 0x2f, 0x1e, 0xd0, 0x11, 0x98, 0x19, 0x00, 0xaa, 0x00, 0x40, 0x52, 0x9b}

// CannotChangePassword reads a binary security descriptor and reports
// whether it denies User-Change-Password to Everyone or to SELF.
func CannotChangePassword(sd []byte) (bool, error) {
	if len(sd) < 20 {
		return false, errors.New("security descriptor too short")
	}
	off := int(binary.LittleEndian.Uint32(sd[16:20]))
	if off == 0 {
		return false, nil // no DACL
	}
	if off+8 > len(sd) {
		return false, errors.New("security descriptor: bad DACL offset")
	}
	count := int(binary.LittleEndian.Uint16(sd[off+4:]))
	p := off + 8
	for i := 0; i < count; i++ {
		if p+8 > len(sd) {
			return false, errors.New("security descriptor: truncated ACL")
		}
		typ, flags := sd[p], sd[p+1]
		size := int(binary.LittleEndian.Uint16(sd[p+2:]))
		if size < 8 || p+size > len(sd) {
			return false, errors.New("security descriptor: bad ACE size")
		}
		ace := sd[p : p+size]
		p += size
		const deniedObject = 0x06
		if typ != deniedObject || flags&0x08 != 0 { // 0x08: inherit-only
			continue
		}
		mask := binary.LittleEndian.Uint32(ace[4:])
		if mask&0x100 == 0 { // ADS_RIGHT_DS_CONTROL_ACCESS
			continue
		}
		objFlags := binary.LittleEndian.Uint32(ace[8:])
		q := 12
		if objFlags&1 == 0 {
			continue // applies to every control right: not what the GUI sets
		}
		if q+16 > len(ace) || [16]byte(ace[q:q+16]) != guidChangePassword {
			continue
		}
		q += 16
		if objFlags&2 != 0 {
			q += 16
		}
		if q >= len(ace) {
			continue
		}
		sid, err := gmsa.SIDString(ace[q:])
		if err != nil {
			continue
		}
		if sid == "S-1-1-0" || sid == "S-1-5-10" {
			return true, nil
		}
	}
	return false, nil
}
