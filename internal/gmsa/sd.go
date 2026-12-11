package gmsa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// This file turns Windows security identifiers (SIDs) and the small
// security descriptor stored in msDS-GroupMSAMembership between their
// binary (wire) form and text. LDAP hands both over as raw bytes, and Go
// has no Windows security API on Linux, so we do it by hand.

// SIDString formats a binary SID as "S-1-5-21-...".
//
// Layout (MS-DTYP 2.4.2.2): revision (1 byte), sub-authority count (1),
// identifier authority (6, big-endian), then count x 4-byte sub-authorities
// (little-endian). Yes, both endiannesses in one 28-byte structure.
func SIDString(b []byte) (string, error) {
	if len(b) < 8 {
		return "", errors.New("sid: too short")
	}
	n := int(b[1])
	if b[0] != 1 || len(b) < 8+4*n {
		return "", errors.New("sid: bad revision or length")
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	var s strings.Builder
	fmt.Fprintf(&s, "S-1-%d", auth)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&s, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return s.String(), nil
}

// SIDBytes parses "S-1-5-21-..." into its binary form.
func SIDBytes(s string) ([]byte, error) {
	parts := strings.Split(s, "-")
	if len(parts) < 3 || !strings.EqualFold(parts[0], "S") || parts[1] != "1" {
		return nil, fmt.Errorf("sid: %q is not S-1-...", s)
	}
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("sid: bad authority in %q", s)
	}
	subs := parts[3:]
	if len(subs) > 15 {
		return nil, fmt.Errorf("sid: too many sub-authorities in %q", s)
	}
	b := make([]byte, 8+4*len(subs))
	b[0], b[1] = 1, byte(len(subs))
	for i := 0; i < 6; i++ {
		b[7-i] = byte(auth >> (8 * i))
	}
	for i, p := range subs {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("sid: bad sub-authority %q in %q", p, s)
		}
		binary.LittleEndian.PutUint32(b[8+4*i:], uint32(v))
	}
	return b, nil
}

// Security descriptor constants (MS-DTYP 2.4.6).
const (
	sdRevision       = 1
	seDACLPresent    = 0x0004
	seSelfRelative   = 0x8000
	aclRevision      = 2
	aceAccessAllowed = 0x00
	sidBuiltinAdmins = "S-1-5-32-544"
	// RetrieveMask is the access mask PowerShell's
	// -PrincipalsAllowedToRetrieveManagedPassword writes for each
	// principal: 0x000F01FF. The DC only checks that the caller has an
	// allow ACE; we write the same value so the result looks exactly like
	// what the AD module produces.
	RetrieveMask uint32 = 0x000F01FF
)

// MembershipSD builds the msDS-GroupMSAMembership value that lets the
// given SIDs retrieve the gMSA password. In SDDL it reads
//
//	O:BAD:(A;;0xf01ff;;;<sid1>)(A;;0xf01ff;;;<sid2>)...
//
// owner BUILTIN\Administrators, no group, a DACL with one allow ACE per
// principal. It is a "self-relative" descriptor: one contiguous blob in
// which the header points at the owner SID and the DACL by byte offset.
func MembershipSD(sids []string) ([]byte, error) {
	owner, _ := SIDBytes(sidBuiltinAdmins)
	var aces []byte
	for _, s := range sids {
		sb, err := SIDBytes(s)
		if err != nil {
			return nil, err
		}
		// ACE: type, flags, size (LE16), mask (LE32), SID.
		size := 8 + len(sb)
		ace := make([]byte, 8, size)
		ace[0], ace[1] = aceAccessAllowed, 0
		binary.LittleEndian.PutUint16(ace[2:], uint16(size))
		binary.LittleEndian.PutUint32(ace[4:], RetrieveMask)
		aces = append(aces, append(ace, sb...)...)
	}
	// ACL header: revision, sbz1, size (LE16), ace count (LE16), sbz2.
	acl := make([]byte, 8, 8+len(aces))
	acl[0] = aclRevision
	binary.LittleEndian.PutUint16(acl[2:], uint16(8+len(aces)))
	binary.LittleEndian.PutUint16(acl[4:], uint16(len(sids)))
	acl = append(acl, aces...)

	// SD header (20 bytes): revision, sbz1, control (LE16), then offsets
	// (LE32) of owner, group, SACL, DACL; 0 means "absent".
	hdr := make([]byte, 20)
	hdr[0] = sdRevision
	binary.LittleEndian.PutUint16(hdr[2:], seDACLPresent|seSelfRelative)
	binary.LittleEndian.PutUint32(hdr[4:], 20)                     // owner right after the header
	binary.LittleEndian.PutUint32(hdr[16:], uint32(20+len(owner))) // DACL after the owner
	out := append(hdr, owner...)
	return append(out, acl...), nil
}

// MembershipSIDs returns the SIDs that have an allow ACE in a
// msDS-GroupMSAMembership value, in order. Deny ACEs and object ACEs are
// skipped (PowerShell never writes them, and we only need to know who is
// already allowed).
func MembershipSIDs(sd []byte) ([]string, error) {
	if len(sd) < 20 || sd[0] != sdRevision {
		return nil, errors.New("security descriptor: bad header")
	}
	ctl := binary.LittleEndian.Uint16(sd[2:])
	off := int(binary.LittleEndian.Uint32(sd[16:]))
	if ctl&seDACLPresent == 0 || off == 0 {
		return nil, nil
	}
	if off+8 > len(sd) {
		return nil, errors.New("security descriptor: DACL offset out of range")
	}
	count := int(binary.LittleEndian.Uint16(sd[off+4:]))
	p := off + 8
	var out []string
	for i := 0; i < count; i++ {
		if p+8 > len(sd) {
			return nil, errors.New("security descriptor: ACE out of range")
		}
		typ := sd[p]
		size := int(binary.LittleEndian.Uint16(sd[p+2:]))
		if size < 8 || p+size > len(sd) {
			return nil, errors.New("security descriptor: bad ACE size")
		}
		if typ == aceAccessAllowed {
			s, err := SIDString(sd[p+8 : p+size])
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		p += size
	}
	return out, nil
}
