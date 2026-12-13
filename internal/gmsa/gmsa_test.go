package gmsa

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func testAccount() Account {
	a := Account{Name: "pwagent", CredentialID: 1, LDAP: Conn{URL: "ldaps://dc1.corp.example.com"},
		AccountOU: testSrvOU, GroupOU: testGrpOU}
	if err := a.Normalize(); err != nil {
		panic(err)
	}
	return a
}

func TestSIDRoundTrip(t *testing.T) {
	for _, s := range []string{"S-1-5-32-544", "S-1-5-21-3623811015-3361044348-30300820-1013", "S-1-1-0"} {
		b, err := SIDBytes(s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SIDString(b)
		if err != nil || got != s {
			t.Fatalf("%s -> %x -> %s (%v)", s, b, got, err)
		}
	}
	// BUILTIN\Administrators, as Windows encodes it.
	b, _ := SIDBytes("S-1-5-32-544")
	if hex.EncodeToString(b) != "01020000000000052000000020020000" {
		t.Fatalf("got %x", b)
	}
	for _, bad := range []string{"", "S-1", "X-1-5", "S-1-5-x", "S-2-5-1"} {
		if _, err := SIDBytes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := SIDString([]byte{1, 5, 0, 0}); err == nil {
		t.Error("short SID accepted")
	}
}

func TestMembershipSD(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1105"
	sd, err := MembershipSD([]string{sid})
	if err != nil {
		t.Fatal(err)
	}
	// Hand-checked layout of O:BAD:(A;;0xf01ff;;;S-1-5-21-1-2-3-1105):
	//   header: rev 1, sbz 0, control 0x8004, owner@20, group 0, sacl 0, dacl@36
	//   owner:  S-1-5-32-544 (16 bytes)
	//   ACL:    rev 2, size 8+36, 1 ACE
	//   ACE:    type 0, flags 0, size 36, mask 0x000f01ff, SID (28 bytes)
	want := "0100" + "0480" + "14000000" + "00000000" + "00000000" + "24000000" +
		"01020000000000052000000020020000" +
		"0200" + "2c00" + "0100" + "0000" +
		"00" + "00" + "2400" + "ff010f00" +
		"010500000000000515000000010000000200000003000000" + "51040000"
	if got := hex.EncodeToString(sd); got != want {
		t.Fatalf("SD\n got %s\nwant %s", got, want)
	}
	sids, err := MembershipSIDs(sd)
	if err != nil || len(sids) != 1 || sids[0] != sid {
		t.Fatalf("parsed %v %v", sids, err)
	}
	two, _ := MembershipSD([]string{sid, "S-1-5-21-1-2-3-2000"})
	if sids, _ := MembershipSIDs(two); len(sids) != 2 || sids[1] != "S-1-5-21-1-2-3-2000" {
		t.Fatalf("two: %v", sids)
	}
	empty, _ := MembershipSD(nil)
	if sids, err := MembershipSIDs(empty); err != nil || len(sids) != 0 {
		t.Fatalf("empty: %v %v", sids, err)
	}
	if _, err := MembershipSIDs([]byte{1, 0, 4}); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestNormalize(t *testing.T) {
	a := testAccount()
	if a.GroupName != "pwagent-hosts" || a.PasswordIntervalDays != 30 || a.EncryptionTypes != 0x18 || a.State != StatePlanned {
		t.Fatalf("defaults %+v", a)
	}
	b := testAccount()
	b.Name = "PWAGENT$"
	if err := b.Normalize(); err != nil || b.Name != "PWAGENT" {
		t.Fatalf("trailing $: %v %q", err, b.Name)
	}
	for name, mut := range map[string]func(*Account){
		"long name":  func(a *Account) { a.Name = "abcdefghijklmnop" },
		"bad name":   func(a *Account) { a.Name = "pw,agent" },
		"bad group":  func(a *Account) { a.GroupName = "a=b" },
		"no cred":    func(a *Account) { a.CredentialID = 0 },
		"bad ou":     func(a *Account) { a.AccountOU = "not a dn" },
		"no ou":      func(a *Account) { a.GroupOU = "" },
		"plain ldap": func(a *Account) { a.LDAP.URL = "ldap://dc1" },
		"interval":   func(a *Account) { a.PasswordIntervalDays = -1 },
	} {
		c := testAccount()
		mut(&c)
		if err := c.Normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func statuses(r Report) map[string]string {
	m := map[string]string{}
	for _, c := range r.Checks {
		m[c.Name] = c.Status
	}
	return m
}

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	f := newFakeDir()
	a := testAccount()
	rep := Check(ctx, f, &a, now)
	if !rep.OK {
		t.Fatalf("report %+v", rep)
	}
	if a.Domain != "CORP" || a.DNSDomain != "corp.example.com" || a.DomainDN != testDomain {
		t.Fatalf("domain %+v", a)
	}
	st := statuses(rep)
	for _, k := range []string{"domain", "dc_level", "schema", "kds_root_key", "account_ou", "group_ou", "gmsa_object", "group_object"} {
		if st[k] != CheckOK {
			t.Errorf("%s = %q", k, st[k])
		}
	}

	t.Run("no delegation", func(t *testing.T) {
		f := newFakeDir()
		f.canMake = map[string][]string{}
		a := testAccount()
		rep := Check(ctx, f, &a, now)
		if rep.OK || statuses(rep)["account_ou"] != CheckFail || statuses(rep)["group_ou"] != CheckFail {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("no kds key", func(t *testing.T) {
		f := newFakeDir()
		delete(f.objs, strings.ToLower("CN=key1,"+kdsContainer(testConfig)))
		a := testAccount()
		if rep := Check(ctx, f, &a, now); rep.OK || statuses(rep)["kds_root_key"] != CheckFail {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("kds key not yet effective", func(t *testing.T) {
		f := newFakeDir()
		// 2027-01-01 in FILETIME.
		f.put("CN=key1,"+kdsContainer(testConfig), map[string]string{"objectClass": "msKds-ProvRootKey", "msKds-UseStartTime": "134432352000000000"})
		a := testAccount()
		rep := Check(ctx, f, &a, now)
		if !rep.OK || statuses(rep)["kds_root_key"] != CheckWarn {
			t.Fatalf("%+v", rep)
		}
	})
	// What an ordinary account gets from a real DC: the key object without
	// any attribute.
	t.Run("kds key attributes hidden", func(t *testing.T) {
		f := newFakeDir()
		f.put("CN=key1,"+kdsContainer(testConfig), nil)
		a := testAccount()
		rep := Check(ctx, f, &a, now)
		if !rep.OK || statuses(rep)["kds_root_key"] != CheckWarn {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("kds container unreadable", func(t *testing.T) {
		f := newFakeDir()
		delete(f.objs, strings.ToLower(kdsContainer(testConfig)))
		a := testAccount()
		if rep := Check(ctx, f, &a, now); !rep.OK || statuses(rep)["kds_root_key"] != CheckWarn {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("name taken", func(t *testing.T) {
		f := newFakeDir()
		f.put("CN=pwagent-hosts,OU=Other,"+testDomain, map[string]string{"objectClass": "group", "sAMAccountName": "pwagent-hosts"})
		a := testAccount()
		if rep := Check(ctx, f, &a, now); rep.OK || statuses(rep)["group_object"] != CheckFail {
			t.Fatalf("%+v", rep)
		}
		a.AdoptExisting = true
		if rep := Check(ctx, f, &a, now); !rep.OK || statuses(rep)["group_object"] != CheckWarn {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("old dc", func(t *testing.T) {
		f := newFakeDir()
		f.put("", map[string]string{"defaultNamingContext": testDomain, "configurationNamingContext": testConfig,
			"schemaNamingContext": testSchema, "domainControllerFunctionality": "4"})
		a := testAccount()
		if rep := Check(ctx, f, &a, now); statuses(rep)["dc_level"] != CheckWarn {
			t.Fatalf("%+v", rep)
		}
	})
}

func TestProvisionAndTeardown(t *testing.T) {
	f := newFakeDir()
	now := time.Now()
	a, err := Provision(ctx, f, testAccount(), now)
	if err != nil {
		t.Fatal(err)
	}
	if a.State != StateProvisioned || !a.CreatedAccount || !a.CreatedGroup || a.Principal() != `CORP\pwagent$` {
		t.Fatalf("%+v", a)
	}
	if a.DNSHostName != "pwagent.corp.example.com" {
		t.Fatalf("dns host name %q", a.DNSHostName)
	}
	g, ok := f.get("CN=pwagent-hosts," + testGrpOU)
	if !ok || g.Get("groupType") != "-2147483646" {
		t.Fatalf("group %+v", g)
	}
	m, ok := f.get("CN=pwagent," + testSrvOU)
	if !ok || m.Get("sAMAccountName") != "pwagent$" || m.Get("msDS-ManagedPasswordInterval") != "30" ||
		m.Get("msDS-SupportedEncryptionTypes") != "24" || m.Get("userAccountControl") != "4096" {
		t.Fatalf("gmsa %+v", m)
	}
	if sids, _ := MembershipSIDs(m.Raw("msDS-GroupMSAMembership")); len(sids) != 1 || sids[0] != a.GroupSID {
		t.Fatalf("retrieve ACL %v, group %s", sids, a.GroupSID)
	}
	// A provisioned account passes Check, including the ACL check.
	if rep := Check(ctx, f, &a, now); !rep.OK || statuses(rep)["retrieve_acl"] != CheckOK {
		t.Fatalf("%+v", rep)
	}

	// Idempotent; and it repairs an ACL someone emptied.
	empty, _ := MembershipSD(nil)
	_ = f.Modify(ctx, a.AccountDN, ModReplace, "msDS-GroupMSAMembership", [][]byte{empty})
	if rep := Check(ctx, f, &a, now); rep.OK {
		t.Fatal("check should notice the broken ACL")
	}
	again, err := Provision(ctx, f, a, now)
	if err != nil || again.AccountDN != a.AccountDN || !again.CreatedAccount {
		t.Fatalf("again: %v %+v", err, again)
	}
	m, _ = f.get(a.AccountDN)
	if sids, _ := MembershipSIDs(m.Raw("msDS-GroupMSAMembership")); len(sids) != 1 {
		t.Fatalf("not repaired: %v", sids)
	}

	// Hosts.
	comp, err := FindComputer(ctx, f, a.DomainDN, "web01", "web01.corp.example.com")
	if err != nil || !strings.HasPrefix(comp.DN, "CN=WEB01,") || comp.DomainController {
		t.Fatalf("find: %+v %v", comp, err)
	}
	dn := comp.DN
	if added, err := AddMember(ctx, f, a.GroupDN, dn); err != nil || !added {
		t.Fatalf("add: %v %v", added, err)
	}
	if added, err := AddMember(ctx, f, a.GroupDN, dn); err != nil || added {
		t.Fatalf("second add: %v %v", added, err)
	}
	if err := RemoveMember(ctx, f, a.GroupDN, dn); err != nil {
		t.Fatal(err)
	}
	if err := RemoveMember(ctx, f, a.GroupDN, dn); err != nil {
		t.Fatalf("removing a non-member must be fine: %v", err)
	}

	down, err := Teardown(ctx, f, again, nil)
	if err != nil {
		t.Fatal(err)
	}
	if down.State != StatePlanned || down.AccountDN != "" || down.GroupDN != "" {
		t.Fatalf("%+v", down)
	}
	if _, ok := f.get(a.AccountDN); ok {
		t.Fatal("gMSA not deleted")
	}
	if _, ok := f.get(a.GroupDN); ok {
		t.Fatal("group not deleted")
	}
}

func TestProvisionRollsBackGroupWhenGMSAFails(t *testing.T) {
	f := newFakeDir()
	f.failAdd = classGMSA
	a, err := Provision(ctx, f, testAccount(), time.Now())
	if err == nil || !strings.Contains(err.Error(), "insufficient access") {
		t.Fatalf("got %v", err)
	}
	if a.CreatedGroup || a.GroupDN != "" || a.State != StatePlanned {
		t.Fatalf("%+v", a)
	}
	if _, ok := f.get("CN=pwagent-hosts," + testGrpOU); ok {
		t.Fatal("group left behind")
	}
}

func TestProvisionExistingObjects(t *testing.T) {
	f := newFakeDir()
	otherSID, _ := SIDBytes("S-1-5-21-1-2-3-999")
	sd, _ := MembershipSD([]string{"S-1-5-21-1-2-3-999"})
	existing := "CN=pwagent,OU=Legacy," + testDomain
	f.objs[strings.ToLower(existing)] = Entry{DN: existing, Attrs: map[string][][]byte{
		"objectclass": {[]byte(classGMSA)}, "samaccountname": {[]byte("pwagent$")},
		"objectsid": {otherSID}, "msds-groupmsamembership": {sd},
	}}
	if _, err := Provision(ctx, f, testAccount(), time.Now()); err == nil || !strings.Contains(err.Error(), "adopt_existing") {
		t.Fatalf("got %v", err)
	}
	// The group created on the way was rolled back.
	if _, ok := f.get("CN=pwagent-hosts," + testGrpOU); ok {
		t.Fatal("group left behind")
	}

	acct := testAccount()
	acct.AdoptExisting = true
	a, err := Provision(ctx, f, acct, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if a.CreatedAccount || !a.CreatedGroup || !strings.EqualFold(a.AccountDN, existing) {
		t.Fatalf("%+v", a)
	}
	m, _ := f.get(existing)
	sids, _ := MembershipSIDs(m.Raw("msDS-GroupMSAMembership"))
	if len(sids) != 2 || sids[0] != "S-1-5-21-1-2-3-999" || sids[1] != a.GroupSID {
		t.Fatalf("existing principal must be kept and ours added: %v", sids)
	}
	down, err := Teardown(ctx, f, a, nil)
	if err != nil || down.State != StatePlanned {
		t.Fatalf("%v %+v", err, down)
	}
	m, ok := f.get(existing)
	if !ok {
		t.Fatal("adopted gMSA must not be deleted")
	}
	if sids, _ := MembershipSIDs(m.Raw("msDS-GroupMSAMembership")); len(sids) != 1 || sids[0] != "S-1-5-21-1-2-3-999" {
		t.Fatalf("only our ACE should go: %v", sids)
	}

	// Adopted group: teardown removes only our members.
	f2 := newFakeDir()
	gsid, _ := SIDBytes("S-1-5-21-1-2-3-555")
	gdn := "CN=pwagent-hosts,OU=Other," + testDomain
	f2.objs[strings.ToLower(gdn)] = Entry{DN: gdn, Attrs: map[string][][]byte{
		"objectclass": {[]byte("group")}, "samaccountname": {[]byte("pwagent-hosts")}, "objectsid": {gsid},
		"member": {[]byte("CN=DB01,OU=Servers," + testDomain)},
	}}
	a2, err := Provision(ctx, f2, acct, time.Now())
	if err != nil || a2.CreatedGroup || !a2.CreatedAccount {
		t.Fatalf("%v %+v", err, a2)
	}
	web := "CN=WEB01,OU=Servers," + testDomain
	_, _ = AddMember(ctx, f2, gdn, web)
	if _, err := Teardown(ctx, f2, a2, []string{web}); err != nil {
		t.Fatal(err)
	}
	g, ok := f2.get(gdn)
	if !ok || len(g.Attrs["member"]) != 1 || !bytes.Contains(g.Attrs["member"][0], []byte("DB01")) {
		t.Fatalf("adopted group: %+v", g)
	}
}

func TestFindComputer(t *testing.T) {
	f := newFakeDir()
	for _, c := range []struct{ name, addr, want, err string }{
		{"web01", "10.0.0.5", "CN=WEB01", ""},
		{"WEB01.corp.example.com", "", "CN=WEB01", ""},
		{"whatever", "db01.corp.example.com", "CN=DB01", ""},
		{"nothere", "nothere.corp.example.com", "", "no computer account"},
		{"10.0.0.5", "10.0.0.5", "", "only an IP"},
		{"web01", "db01.corp.example.com", "", "several"},
	} {
		comp, err := FindComputer(ctx, f, testDomain, c.name, c.addr)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s/%s: got %+v %v", c.name, c.addr, comp, err)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(comp.DN, c.want+",") {
			t.Errorf("%s/%s: got %+v %v", c.name, c.addr, comp, err)
		}
	}
	f.put("CN=DC1,OU=Domain Controllers,"+testDomain, map[string]string{"objectClass": "computer", "objectCategory": "computer",
		"sAMAccountName": "DC1$", "dNSHostName": "dc1.corp.example.com", "userAccountControl": "532480"})
	if comp, err := FindComputer(ctx, f, testDomain, "dc1", ""); err != nil || !comp.DomainController {
		t.Fatalf("dc: %+v %v", comp, err)
	}
}

func TestFileTime(t *testing.T) {
	got := fileTime([]byte("132223104000000000"))
	if !got.Equal(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %v", got)
	}
	if !fileTime([]byte("0")).IsZero() || !fileTime(nil).IsZero() {
		t.Fatal("zero")
	}
}
