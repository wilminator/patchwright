// Package gmsa lets Patchwright create, use and tear down a group managed
// service account (gMSA) for patchwright-agent on Windows, using an Active
// Directory "integration account" that has been delegated just enough
// rights (docs/gmsa.md).
//
// What a gMSA is, briefly: an AD account whose password Active Directory
// generates and rotates itself (from the forest's KDS root key). Nobody
// knows the password. A computer may fetch it, and so run a service as the
// account, only if it is listed in the gMSA's msDS-GroupMSAMembership
// attribute (PowerShell calls it PrincipalsAllowedToRetrieveManagedPassword).
// We list one security group there, and put the computer account of every
// host that runs the agent into that group. Deploying an agent adds the
// host; removing the agent takes it out again.
//
// Objects Patchwright manages, per gMSA profile:
//
//	CN=<name>,<account_ou>        msDS-GroupManagedServiceAccount, sAMAccountName <name>$
//	CN=<group_name>,<group_ou>    global security group, members = host computer accounts
//
// The LDAP work is behind the Directory interface. No test environment has
// a real domain controller, so the tests use an in-memory fake; what that
// leaves untested is listed in docs/gmsa.md.
package gmsa

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Account states.
const (
	StatePlanned     = "planned"     // saved, nothing created in AD (or torn down)
	StateProvisioned = "provisioned" // gMSA and group exist and are linked
)

// Defaults.
const (
	DefaultPasswordIntervalDays = 30
	// DefaultEncryptionTypes is AES128 | AES256 (0x8 | 0x10). RC4 is left
	// out on purpose: it is deprecated for Kerberos.
	DefaultEncryptionTypes = 0x18
	// uacWorkstationTrust is userAccountControl WORKSTATION_TRUST_ACCOUNT,
	// which New-ADServiceAccount sets on every gMSA.
	uacWorkstationTrust = 4096
	// groupTypeGlobalSecurity is ADS_GROUP_TYPE_GLOBAL_GROUP |
	// ADS_GROUP_TYPE_SECURITY_ENABLED (0x2 | 0x80000000) as a signed int32,
	// which is how AD stores it.
	groupTypeGlobalSecurity = "-2147483646"
	// classGMSA and classGroup are the object classes we create.
	classGMSA  = "msDS-GroupManagedServiceAccount"
	classGroup = "group"
)

// Account is one gMSA profile: where and how to create the gMSA, and what
// Patchwright created (so teardown deletes only that).
type Account struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"` // sAMAccountName without the trailing $
	Description string `json:"description"`
	LDAP        Conn   `json:"ldap"`
	// CredentialID is the AD integration account (a core credential with
	// a password). Its rights are described in docs/gmsa.md.
	CredentialID int64  `json:"credential_id"`
	AccountOU    string `json:"account_ou"` // where the gMSA object lives
	GroupOU      string `json:"group_ou"`   // where the hosts group lives
	GroupName    string `json:"group_name"` // default "<name>-hosts"
	// DNSHostName is required on a gMSA; default <name>.<domain DNS name>.
	DNSHostName          string `json:"dns_host_name"`
	PasswordIntervalDays int    `json:"password_interval_days"` // set once, at creation
	EncryptionTypes      int    `json:"encryption_types"`
	// AdoptExisting lets Provision take over a gMSA or group that already
	// exists instead of failing. Adopted objects are never deleted by
	// Teardown; only our changes to them are undone.
	AdoptExisting bool `json:"adopt_existing"`
	// AllowDomainControllers lets domain controllers into the hosts group.
	// Off by default: on a DC the agent puts its account into the
	// domain's built-in Administrators group, so the gMSA (and whoever can
	// edit the hosts group) would hold domain-wide admin rights. Use a
	// separate profile for DCs if you need one.
	AllowDomainControllers bool `json:"allow_domain_controllers"`

	// Filled by Check/Provision.
	State          string     `json:"state"`
	Domain         string     `json:"domain"`     // NetBIOS name, e.g. CORP
	DNSDomain      string     `json:"dns_domain"` // e.g. corp.example.com
	DomainDN       string     `json:"domain_dn"`  // e.g. DC=corp,DC=example,DC=com
	AccountDN      string     `json:"account_dn"`
	AccountSID     string     `json:"account_sid"`
	GroupDN        string     `json:"group_dn"`
	GroupSID       string     `json:"group_sid"`
	CreatedAccount bool       `json:"created_account"`
	CreatedGroup   bool       `json:"created_group"`
	ProvisionedAt  *time.Time `json:"provisioned_at"`
	LastCheck      *Report    `json:"last_check,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Principal is the name the agent's service runs as: DOMAIN\name$.
func (a Account) Principal() string {
	if a.Domain == "" {
		return ""
	}
	return a.Domain + `\` + a.Name + "$"
}

var (
	// A gMSA's sAMAccountName is limited like a computer's: 15 characters
	// before the $ (the NetBIOS name limit). Stay with the safe set.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)
	// Group names: AD forbids " / \ [ ] : ; | = , + * ? < > and more; we
	// allow a conservative set so names never need DN escaping.
	groupRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
)

// Normalize fills defaults and validates the user-editable fields.
func (a *Account) Normalize() error {
	a.Name = strings.TrimSuffix(strings.TrimSpace(a.Name), "$")
	if !nameRE.MatchString(a.Name) {
		return fmt.Errorf("name %q must be 1-15 letters, digits, - or _ (no trailing $ needed)", a.Name)
	}
	if a.GroupName == "" {
		a.GroupName = a.Name + "-hosts"
	}
	if !groupRE.MatchString(a.GroupName) {
		return fmt.Errorf("group_name %q must be 1-64 letters, digits, space, . - or _", a.GroupName)
	}
	if err := a.LDAP.Validate(); err != nil {
		return err
	}
	if a.CredentialID == 0 {
		return errors.New("credential_id (the AD integration account) is required")
	}
	for _, f := range []struct{ name, dn string }{{"account_ou", a.AccountOU}, {"group_ou", a.GroupOU}} {
		if f.dn == "" {
			return fmt.Errorf("%s is required", f.name)
		}
		if _, err := ldap.ParseDN(f.dn); err != nil {
			return fmt.Errorf("%s: invalid DN %q: %v", f.name, f.dn, err)
		}
	}
	if a.PasswordIntervalDays == 0 {
		a.PasswordIntervalDays = DefaultPasswordIntervalDays
	}
	if a.PasswordIntervalDays < 1 || a.PasswordIntervalDays > 3650 {
		return errors.New("password_interval_days must be 1-3650")
	}
	if a.EncryptionTypes == 0 {
		a.EncryptionTypes = DefaultEncryptionTypes
	}
	if a.State == "" {
		a.State = StatePlanned
	}
	return nil
}

// ---- checks ----

// Check status values.
const (
	CheckOK   = "ok"
	CheckWarn = "warn" // provisioning works, but something needs attention
	CheckFail = "fail" // provisioning would fail
)

// CheckItem is one preflight result.
type CheckItem struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Report is the result of Check.
type Report struct {
	OK        bool        `json:"ok"` // no item failed
	Checks    []CheckItem `json:"checks"`
	CheckedAt time.Time   `json:"checked_at"`
}

func (r *Report) add(name, status, format string, args ...any) {
	r.Checks = append(r.Checks, CheckItem{Name: name, Status: status, Detail: fmt.Sprintf(format, args...)})
	if status == CheckFail {
		r.OK = false
	}
}

// domainInfo is what rootDSE and the Partitions container tell us.
type domainInfo struct {
	DomainDN, ConfigDN, SchemaDN string
	NetBIOS, DNSRoot             string
	DCLevel                      int
}

// The KDS root keys live in the configuration partition (forest-wide).
func kdsContainer(configDN string) string {
	return "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + configDN
}

func readDomain(ctx context.Context, d Directory) (domainInfo, error) {
	var di domainInfo
	root, err := d.Search(ctx, "", ScopeBase, "(objectClass=*)",
		[]string{"defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "domainControllerFunctionality"})
	if err != nil {
		return di, fmt.Errorf("read rootDSE: %w", err)
	}
	if len(root) == 0 || root[0].Get("defaultNamingContext") == "" {
		return di, errors.New("rootDSE has no defaultNamingContext: is this an Active Directory domain controller?")
	}
	r := root[0]
	di.DomainDN, di.ConfigDN, di.SchemaDN = r.Get("defaultNamingContext"), r.Get("configurationNamingContext"), r.Get("schemaNamingContext")
	di.DCLevel, _ = strconv.Atoi(r.Get("domainControllerFunctionality"))
	refs, err := d.Search(ctx, "CN=Partitions,"+di.ConfigDN, ScopeOne,
		"(&(objectClass=crossRef)(nCName="+ldap.EscapeFilter(di.DomainDN)+"))", []string{"nETBIOSName", "dnsRoot"})
	if err != nil {
		return di, fmt.Errorf("read domain names: %w", err)
	}
	if len(refs) == 0 || refs[0].Get("nETBIOSName") == "" {
		return di, fmt.Errorf("no crossRef with a NetBIOS name for %s", di.DomainDN)
	}
	di.NetBIOS, di.DNSRoot = strings.ToUpper(refs[0].Get("nETBIOSName")), strings.ToLower(refs[0].Get("dnsRoot"))
	return di, nil
}

// fileTime parses an AD FILETIME (100 ns ticks since 1601) given as decimal
// text or as an 8-byte little-endian value.
func fileTime(v []byte) time.Time {
	var n int64
	if x, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64); err == nil {
		n = x
	} else if len(v) == 8 {
		n = int64(binary.LittleEndian.Uint64(v))
	}
	const epochDiff = 116444736000000000
	if n <= epochDiff {
		return time.Time{}
	}
	t := n - epochDiff
	return time.Unix(t/1e7, (t%1e7)*100).UTC()
}

// findOne returns the single object in the domain with sAMAccountName sam,
// or nil.
func findSAM(ctx context.Context, d Directory, domainDN, sam string, attrs []string) (*Entry, error) {
	res, err := d.Search(ctx, domainDN, ScopeSub, "(sAMAccountName="+ldap.EscapeFilter(sam)+")", attrs)
	if err != nil {
		return nil, err
	}
	switch len(res) {
	case 0:
		return nil, nil
	case 1:
		return &res[0], nil
	}
	return nil, fmt.Errorf("%d objects have sAMAccountName %s", len(res), sam)
}

func hasClass(e Entry, class string) bool {
	return slices.ContainsFunc(e.Values("objectClass"), func(c string) bool { return strings.EqualFold(c, class) })
}

// canCreate reports whether the bound account may create class objects
// under dn. allowedChildClassesEffective is a constructed attribute: AD
// computes it per caller from the ACL, so it answers "do my delegated
// rights work?" without trying a write.
func canCreate(ctx context.Context, d Directory, dn, class string) (exists, ok bool, err error) {
	res, err := d.Search(ctx, dn, ScopeBase, "(objectClass=*)", []string{"allowedChildClassesEffective"})
	if err != nil || len(res) == 0 {
		return false, false, err
	}
	return true, slices.ContainsFunc(res[0].Values("allowedChildClassesEffective"), func(c string) bool { return strings.EqualFold(c, class) }), nil
}

// Check runs the preflight checks and fills a's domain fields. It changes
// nothing in AD.
func Check(ctx context.Context, d Directory, a *Account, now time.Time) Report {
	rep := Report{OK: true, CheckedAt: now.UTC()}
	di, err := readDomain(ctx, d)
	if err != nil {
		rep.add("domain", CheckFail, "%v", err)
		return rep
	}
	a.Domain, a.DNSDomain, a.DomainDN = di.NetBIOS, di.DNSRoot, di.DomainDN
	rep.add("domain", CheckOK, "%s (%s), %s", di.NetBIOS, di.DNSRoot, di.DomainDN)

	// 5 = Windows Server 2012. gMSA passwords are computed by 2012+ DCs.
	if di.DCLevel >= 5 {
		rep.add("dc_level", CheckOK, "domain controller functional level %d", di.DCLevel)
	} else {
		rep.add("dc_level", CheckWarn, "this DC reports functional level %d; gMSAs need Windows Server 2012 (level 5) or later DCs to hand out passwords", di.DCLevel)
	}

	if res, err := d.Search(ctx, di.SchemaDN, ScopeOne, "(lDAPDisplayName="+classGMSA+")", []string{"cn"}); err != nil {
		rep.add("schema", CheckFail, "read schema: %v", err)
	} else if len(res) == 0 {
		rep.add("schema", CheckFail, "the schema has no %s class: the forest needs the Windows Server 2012 schema", classGMSA)
	} else {
		rep.add("schema", CheckOK, "schema has %s", classGMSA)
	}

	checkKDS(ctx, d, di, now, &rep)

	for _, c := range []struct{ name, dn, class string }{
		{"account_ou", a.AccountOU, classGMSA}, {"group_ou", a.GroupOU, classGroup},
	} {
		exists, ok, err := canCreate(ctx, d, c.dn, c.class)
		switch {
		case err != nil:
			rep.add(c.name, CheckFail, "read %s: %v", c.dn, err)
		case !exists:
			rep.add(c.name, CheckFail, "%s does not exist (or the integration account cannot see it)", c.dn)
		case !ok:
			rep.add(c.name, CheckFail, "the integration account may not create %s objects in %s: see docs/gmsa.md for the delegation", c.class, c.dn)
		default:
			rep.add(c.name, CheckOK, "may create %s objects in %s", c.class, c.dn)
		}
	}

	checkExisting(ctx, d, a, &rep)
	return rep
}

func checkKDS(ctx context.Context, d Directory, di domainInfo, now time.Time, rep *Report) {
	cont := kdsContainer(di.ConfigDN)
	base, err := d.Search(ctx, cont, ScopeBase, "(objectClass=*)", []string{"cn"})
	if err != nil || len(base) == 0 {
		rep.add("kds_root_key", CheckWarn,
			"cannot read %s (%v), so the KDS root key could not be checked. Run Get-KdsRootKey as an admin", cont, errOrNone(err))
		return
	}
	// Everything in this container is a root key. Asking for the class
	// (objectClass=msKds-ProvRootKey) finds nothing: each key has protected
	// permissions for admins only, so an ordinary account sees that the
	// object exists but none of its attributes, not even its class.
	keys, err := d.Search(ctx, cont, ScopeOne, "(objectClass=*)", []string{"msKds-UseStartTime"})
	if err != nil {
		rep.add("kds_root_key", CheckWarn, "list KDS root keys: %v", err)
		return
	}
	if len(keys) == 0 {
		rep.add("kds_root_key", CheckFail,
			"no KDS root key found. Without one no host can get a gMSA password. A Domain Admin runs: Add-KdsRootKey -EffectiveImmediately, then waits about 10 hours for replication")
		return
	}
	var earliest time.Time
	for _, k := range keys {
		t := fileTime(k.Raw("msKds-UseStartTime"))
		if t.IsZero() {
			continue
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	switch {
	case earliest.IsZero():
		rep.add("kds_root_key", CheckWarn, "%d KDS root key(s) found. Only admins can read when a key becomes usable (10 hours after Add-KdsRootKey by default); Get-KdsRootKey shows it", len(keys))
	case earliest.After(now):
		rep.add("kds_root_key", CheckWarn, "a KDS root key exists but only becomes usable at %s (%s from now); hosts cannot get the password before then",
			earliest.Format(time.RFC3339), earliest.Sub(now).Round(time.Minute))
	default:
		rep.add("kds_root_key", CheckOK, "%d KDS root key(s), usable since %s", len(keys), earliest.Format(time.RFC3339))
	}
}

func errOrNone(err error) any {
	if err == nil {
		return "not found"
	}
	return err
}

func checkExisting(ctx context.Context, d Directory, a *Account, rep *Report) {
	for _, o := range []struct {
		name, sam, class, ours string
	}{
		{"gmsa_object", a.Name + "$", classGMSA, a.AccountDN},
		{"group_object", a.GroupName, classGroup, a.GroupDN},
	} {
		e, err := findSAM(ctx, d, a.DomainDN, o.sam, []string{"objectClass"})
		switch {
		case err != nil:
			rep.add(o.name, CheckFail, "look up %s: %v", o.sam, err)
		case e == nil && a.State == StateProvisioned:
			rep.add(o.name, CheckFail, "%s was provisioned but no longer exists; provision again to recreate it", o.sam)
		case e == nil:
			rep.add(o.name, CheckOK, "%s does not exist yet; provisioning creates it", o.sam)
		case !hasClass(*e, o.class):
			rep.add(o.name, CheckFail, "%s exists but is not a %s (%s)", o.sam, o.class, e.DN)
		case o.ours != "" && strings.EqualFold(e.DN, o.ours):
			rep.add(o.name, CheckOK, "%s is provisioned (%s)", o.sam, e.DN)
		case a.AdoptExisting:
			rep.add(o.name, CheckWarn, "%s already exists (%s); provisioning adopts it and teardown will not delete it", o.sam, e.DN)
		default:
			rep.add(o.name, CheckFail, "%s already exists (%s); set adopt_existing to manage it, or pick another name", o.sam, e.DN)
		}
	}
	if a.State == StateProvisioned && a.AccountDN != "" && a.GroupSID != "" {
		res, err := d.Search(ctx, a.AccountDN, ScopeBase, "(objectClass=*)", []string{"msDS-GroupMSAMembership"})
		if err == nil && len(res) == 1 {
			sids, err := MembershipSIDs(res[0].Raw("msDS-GroupMSAMembership"))
			if err != nil || !slices.Contains(sids, a.GroupSID) {
				rep.add("retrieve_acl", CheckFail, "%s is no longer allowed to retrieve the gMSA password; provision again to repair", a.GroupName)
			} else {
				rep.add("retrieve_acl", CheckOK, "%s may retrieve the gMSA password", a.GroupName)
			}
		}
	}
}

// ---- provision / teardown ----

// Provision creates (or adopts) the group and the gMSA and links them. It
// is idempotent: on an already provisioned account it re-verifies and
// repairs the link. It returns the updated account even on error, so the
// caller can persist whatever was created before the failure.
func Provision(ctx context.Context, d Directory, a Account, now time.Time) (Account, error) {
	di, err := readDomain(ctx, d)
	if err != nil {
		return a, err
	}
	a.Domain, a.DNSDomain, a.DomainDN = di.NetBIOS, di.DNSRoot, di.DomainDN
	if a.DNSHostName == "" {
		a.DNSHostName = strings.ToLower(a.Name) + "." + di.DNSRoot
	}

	// 1. The group first: the gMSA's ACL names it by SID.
	g, err := findSAM(ctx, d, di.DomainDN, a.GroupName, []string{"objectClass", "objectSid"})
	if err != nil {
		return a, err
	}
	createdGroupNow := false
	switch {
	case g == nil:
		dn := "CN=" + a.GroupName + "," + a.GroupOU
		err := d.Add(ctx, dn, map[string][][]byte{
			"objectClass":    {[]byte("top"), []byte(classGroup)},
			"sAMAccountName": {[]byte(a.GroupName)},
			"groupType":      {[]byte(groupTypeGlobalSecurity)},
			"description":    {[]byte("Patchwright: computers allowed to use the gMSA " + a.Name + "$")},
		})
		if err != nil {
			return a, fmt.Errorf("create group %s: %w", dn, err)
		}
		if g, err = findSAM(ctx, d, di.DomainDN, a.GroupName, []string{"objectClass", "objectSid"}); err != nil || g == nil {
			return a, fmt.Errorf("read back group %s: %v", dn, errOrNone(err))
		}
		a.CreatedGroup, createdGroupNow = true, true
	case !hasClass(*g, classGroup):
		return a, fmt.Errorf("%s exists but is not a group (%s)", a.GroupName, g.DN)
	case strings.EqualFold(g.DN, a.GroupDN):
		// ours from an earlier provision
	case !a.AdoptExisting:
		return a, fmt.Errorf("group %s already exists (%s); set adopt_existing to use it", a.GroupName, g.DN)
	default:
		a.CreatedGroup = false
	}
	a.GroupDN = g.DN
	if a.GroupSID, err = SIDString(g.Raw("objectSid")); err != nil {
		return a, fmt.Errorf("group %s: objectSid: %w", g.DN, err)
	}

	// 2. The gMSA.
	undoGroup := func(cause error) (Account, error) {
		if createdGroupNow {
			if derr := d.Delete(context.WithoutCancel(ctx), a.GroupDN); derr == nil {
				a.CreatedGroup, a.GroupDN, a.GroupSID = false, "", ""
			}
		}
		return a, cause
	}
	attrs := []string{"objectClass", "objectSid", "msDS-GroupMSAMembership"}
	m, err := findSAM(ctx, d, di.DomainDN, a.Name+"$", attrs)
	if err != nil {
		return undoGroup(err)
	}
	switch {
	case m == nil:
		sd, err := MembershipSD([]string{a.GroupSID})
		if err != nil {
			return undoGroup(err)
		}
		dn := "CN=" + a.Name + "," + a.AccountOU
		err = d.Add(ctx, dn, map[string][][]byte{
			"objectClass":                   {[]byte(classGMSA)},
			"sAMAccountName":                {[]byte(a.Name + "$")},
			"dNSHostName":                   {[]byte(a.DNSHostName)},
			"userAccountControl":            {[]byte(strconv.Itoa(uacWorkstationTrust))},
			"msDS-ManagedPasswordInterval":  {[]byte(strconv.Itoa(a.PasswordIntervalDays))},
			"msDS-SupportedEncryptionTypes": {[]byte(strconv.Itoa(a.EncryptionTypes))},
			"msDS-GroupMSAMembership":       {sd},
			"description":                   {[]byte(nonEmpty(a.Description, "Patchwright agent service account"))},
		})
		if err != nil {
			return undoGroup(fmt.Errorf("create gMSA %s: %w", dn, err))
		}
		if m, err = findSAM(ctx, d, di.DomainDN, a.Name+"$", attrs); err != nil || m == nil {
			return a, fmt.Errorf("read back gMSA %s: %v", dn, errOrNone(err))
		}
		a.CreatedAccount = true
	case !hasClass(*m, classGMSA):
		return undoGroup(fmt.Errorf("%s$ exists but is not a gMSA (%s)", a.Name, m.DN))
	case strings.EqualFold(m.DN, a.AccountDN):
	case !a.AdoptExisting:
		return undoGroup(fmt.Errorf("gMSA %s$ already exists (%s); set adopt_existing to use it", a.Name, m.DN))
	default:
		a.CreatedAccount = false
	}
	a.AccountDN = m.DN
	if a.AccountSID, err = SIDString(m.Raw("objectSid")); err != nil {
		return a, fmt.Errorf("gMSA %s: objectSid: %w", m.DN, err)
	}

	// 3. Make sure the group may retrieve the password (adopted gMSA, or
	// someone edited the ACL since).
	if err := setRetriever(ctx, d, a.AccountDN, m.Raw("msDS-GroupMSAMembership"), a.GroupSID, true); err != nil {
		return a, err
	}
	a.State = StateProvisioned
	t := now.UTC()
	a.ProvisionedAt = &t
	return a, nil
}

// setRetriever adds (or removes) sid in the gMSA's retrieve ACL, keeping
// every other principal. It writes only when something changes.
func setRetriever(ctx context.Context, d Directory, dn string, current []byte, sid string, allow bool) error {
	var sids []string
	if len(current) > 0 {
		var err error
		if sids, err = MembershipSIDs(current); err != nil {
			return fmt.Errorf("%s: msDS-GroupMSAMembership: %w", dn, err)
		}
	}
	has := slices.Contains(sids, sid)
	if has == allow {
		return nil
	}
	if allow {
		sids = append(sids, sid)
	} else {
		sids = slices.DeleteFunc(sids, func(s string) bool { return s == sid })
	}
	sd, err := MembershipSD(sids)
	if err != nil {
		return err
	}
	if err := d.Modify(ctx, dn, ModReplace, "msDS-GroupMSAMembership", [][]byte{sd}); err != nil {
		return fmt.Errorf("update who may retrieve the password of %s: %w", dn, err)
	}
	return nil
}

// Teardown deletes what Provision created and undoes what it changed on
// adopted objects. memberDNs are the computer accounts Patchwright added
// to the group; on an adopted group only those are removed.
func Teardown(ctx context.Context, d Directory, a Account, memberDNs []string) (Account, error) {
	if a.AccountDN != "" {
		if a.CreatedAccount {
			if err := d.Delete(ctx, a.AccountDN); err != nil && !IsCode(err, CodeNoSuchObject) {
				return a, fmt.Errorf("delete gMSA %s: %w", a.AccountDN, err)
			}
		} else if a.GroupSID != "" {
			res, err := d.Search(ctx, a.AccountDN, ScopeBase, "(objectClass=*)", []string{"msDS-GroupMSAMembership"})
			if err != nil {
				return a, err
			}
			if len(res) == 1 {
				if err := setRetriever(ctx, d, a.AccountDN, res[0].Raw("msDS-GroupMSAMembership"), a.GroupSID, false); err != nil {
					return a, err
				}
			}
		}
		a.AccountDN, a.AccountSID, a.CreatedAccount = "", "", false
	}
	if a.GroupDN != "" {
		if a.CreatedGroup {
			if err := d.Delete(ctx, a.GroupDN); err != nil && !IsCode(err, CodeNoSuchObject) {
				return a, fmt.Errorf("delete group %s: %w", a.GroupDN, err)
			}
		} else {
			for _, m := range memberDNs {
				if err := RemoveMember(ctx, d, a.GroupDN, m); err != nil {
					return a, err
				}
			}
		}
		a.GroupDN, a.GroupSID, a.CreatedGroup = "", "", false
	}
	a.State, a.ProvisionedAt = StatePlanned, nil
	return a, nil
}

// ---- hosts ----

// uacServerTrust is userAccountControl SERVER_TRUST_ACCOUNT: the computer
// is a domain controller.
const uacServerTrust = 0x2000

// Computer is a computer account found by FindComputer.
type Computer struct {
	DN               string
	DomainController bool
}

// FindComputer finds the computer account of a managed server by its
// name and address: dNSHostName for anything that looks like an FQDN,
// sAMAccountName NAME$ for the short name.
func FindComputer(ctx context.Context, d Directory, domainDN, name, address string) (Computer, error) {
	var ors []string
	add := func(attr, v string) {
		c := "(" + attr + "=" + ldap.EscapeFilter(v) + ")"
		if !slices.Contains(ors, c) {
			ors = append(ors, c)
		}
	}
	for _, v := range []string{name, address} {
		v = strings.TrimSpace(strings.ToLower(v))
		if v == "" || net.ParseIP(v) != nil {
			continue
		}
		short := v
		if i := strings.IndexByte(v, '.'); i > 0 {
			add("dNSHostName", v)
			short = v[:i]
		}
		if len(short) <= 15 {
			add("sAMAccountName", strings.ToUpper(short)+"$")
		}
	}
	if len(ors) == 0 {
		return Computer{}, fmt.Errorf("server %q has no host name to look up in AD (only an IP address)", name)
	}
	filter := "(&(objectCategory=computer)(|" + strings.Join(ors, "") + "))"
	res, err := d.Search(ctx, domainDN, ScopeSub, filter, []string{"dNSHostName", "userAccountControl"})
	if err != nil {
		return Computer{}, fmt.Errorf("find computer account: %w", err)
	}
	switch len(res) {
	case 0:
		return Computer{}, fmt.Errorf("no computer account in AD matches %q / %q: is the host joined to %s?", name, address, domainDN)
	case 1:
		uac, _ := strconv.Atoi(res[0].Get("userAccountControl"))
		return Computer{DN: res[0].DN, DomainController: uac&uacServerTrust != 0}, nil
	}
	dns := make([]string, len(res))
	for i, e := range res {
		dns[i] = e.DN
	}
	return Computer{}, fmt.Errorf("several computer accounts match %q / %q: %s", name, address, strings.Join(dns, "; "))
}

// AddMember adds a computer to the hosts group. added is false if it was
// already a member.
func AddMember(ctx context.Context, d Directory, groupDN, memberDN string) (added bool, err error) {
	err = d.Modify(ctx, groupDN, ModAdd, "member", [][]byte{[]byte(memberDN)})
	if IsCode(err, CodeEntryAlreadyExists, CodeAttributeOrValueExists) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("add %s to %s: %w", memberDN, groupDN, err)
	}
	return true, nil
}

// RemoveMember takes a computer out of the hosts group; not being a member
// (or already deleted) is fine.
func RemoveMember(ctx context.Context, d Directory, groupDN, memberDN string) error {
	err := d.Modify(ctx, groupDN, ModDelete, "member", [][]byte{[]byte(memberDN)})
	if err != nil && !IsCode(err, CodeUnwillingToPerform, CodeNoSuchAttribute, CodeNoSuchObject) {
		return fmt.Errorf("remove %s from %s: %w", memberDN, groupDN, err)
	}
	return nil
}

func nonEmpty(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
