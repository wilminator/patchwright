package gmsa

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// fakeDir is an in-memory stand-in for a domain controller. It implements
// just enough of AD's behaviour for this package: filters with & | ! = and
// presence, base/one/sub scopes, allowedChildClassesEffective computed from
// a "delegation" map, objectSid assignment, and AD's odd result codes for
// group membership changes. It is not a general LDAP server.
type fakeDir struct {
	mu      sync.Mutex
	objs    map[string]Entry // key: lower-case DN
	canMake map[string][]string
	nextRID int
	// failAdd makes Add of objects of this class fail (insufficient rights).
	failAdd string
	ops     []string
}

const (
	testDomain = "DC=corp,DC=example,DC=com"
	testConfig = "CN=Configuration," + testDomain
	testSchema = "CN=Schema," + testConfig
	testSrvOU  = "OU=Service Accounts," + testDomain
	testGrpOU  = "OU=Groups," + testDomain
)

func newFakeDir() *fakeDir {
	f := &fakeDir{objs: map[string]Entry{}, canMake: map[string][]string{}, nextRID: 1100}
	f.put("", map[string]string{"defaultNamingContext": testDomain, "configurationNamingContext": testConfig,
		"schemaNamingContext": testSchema, "domainControllerFunctionality": "7"})
	f.put(testDomain, map[string]string{"objectClass": "domainDNS"})
	f.put("CN=Partitions,"+testConfig, map[string]string{"objectClass": "crossRefContainer"})
	f.put("CN=CORP,CN=Partitions,"+testConfig, map[string]string{"objectClass": "crossRef", "nCName": testDomain, "nETBIOSName": "CORP", "dnsRoot": "corp.example.com"})
	f.put(testSchema, map[string]string{"objectClass": "dMD"})
	f.put("CN=ms-DS-Group-Managed-Service-Account,"+testSchema, map[string]string{"objectClass": "classSchema", "lDAPDisplayName": classGMSA})
	f.put(kdsContainer(testConfig), map[string]string{"objectClass": "msKds-ProvRootKeyContainer"})
	// A root key usable since 2020.
	f.put("CN=key1,"+kdsContainer(testConfig), map[string]string{"objectClass": "msKds-ProvRootKey", "msKds-UseStartTime": "132223104000000000"})
	f.put(testSrvOU, map[string]string{"objectClass": "organizationalUnit"})
	f.put(testGrpOU, map[string]string{"objectClass": "organizationalUnit"})
	f.canMake[strings.ToLower(testSrvOU)] = []string{classGMSA}
	f.canMake[strings.ToLower(testGrpOU)] = []string{classGroup}
	f.put("OU=Servers,"+testDomain, map[string]string{"objectClass": "organizationalUnit"})
	f.computer("WEB01", "web01.corp.example.com")
	f.computer("DB01", "db01.corp.example.com")
	return f
}

func (f *fakeDir) computer(name, dns string) string {
	dn := "CN=" + name + ",OU=Servers," + testDomain
	f.put(dn, map[string]string{"objectClass": "computer", "objectCategory": "computer", "sAMAccountName": name + "$", "dNSHostName": dns})
	return dn
}

func (f *fakeDir) put(dn string, attrs map[string]string) {
	e := Entry{DN: dn, Attrs: map[string][][]byte{}}
	for k, v := range attrs {
		e.Attrs[strings.ToLower(k)] = [][]byte{[]byte(v)}
	}
	f.objs[strings.ToLower(dn)] = e
}

func (f *fakeDir) get(dn string) (Entry, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.objs[strings.ToLower(dn)]
	return e, ok
}

func parentDN(dn string) string {
	if i := strings.Index(dn, ","); i >= 0 {
		return dn[i+1:]
	}
	return ""
}

func inScope(dn, base string, scope int) bool {
	dn, base = strings.ToLower(dn), strings.ToLower(base)
	switch scope {
	case ScopeBase:
		return dn == base
	case ScopeOne:
		return dn != "" && parentDN(dn) == base
	default:
		return dn != "" && (dn == base || strings.HasSuffix(dn, ","+base) || base == "")
	}
}

func match(p *ber.Packet, e Entry) bool {
	switch p.Tag {
	case ldap.FilterAnd:
		for _, c := range p.Children {
			if !match(c, e) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range p.Children {
			if match(c, e) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return !match(p.Children[0], e)
	case ldap.FilterPresent:
		attr := strings.ToLower(p.Data.String())
		return attr == "objectclass" || len(e.Attrs[attr]) > 0
	case ldap.FilterEqualityMatch:
		attr := strings.ToLower(p.Children[0].Value.(string))
		want := p.Children[1].Value.(string)
		return slices.ContainsFunc(e.Attrs[attr], func(v []byte) bool { return strings.EqualFold(string(v), want) })
	}
	panic(fmt.Sprintf("fakeDir: filter tag %d not supported", p.Tag))
}

func (f *fakeDir) Search(_ context.Context, base string, scope int, filter string, attrs []string) ([]Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, err := ldap.CompileFilter(filter)
	if err != nil {
		return nil, err
	}
	if _, ok := f.objs[strings.ToLower(base)]; !ok {
		return nil, nil
	}
	var out []Entry
	for dn, e := range f.objs {
		if !inScope(dn, base, scope) || !match(p, e) {
			continue
		}
		cp := Entry{DN: e.DN, Attrs: map[string][][]byte{}}
		for _, a := range attrs {
			a = strings.ToLower(a)
			if a == "allowedchildclasseseffective" {
				for _, c := range f.canMake[dn] {
					cp.Attrs[a] = append(cp.Attrs[a], []byte(c))
				}
				continue
			}
			if v, ok := e.Attrs[a]; ok {
				cp.Attrs[a] = v
			}
		}
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.DN, b.DN) })
	return out, nil
}

func (f *fakeDir) Add(_ context.Context, dn string, attrs map[string][][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "add "+dn)
	key := strings.ToLower(dn)
	if _, ok := f.objs[key]; ok {
		return &CodeError{Code: CodeEntryAlreadyExists, Msg: "exists"}
	}
	var class string
	for k, v := range attrs {
		if strings.EqualFold(k, "objectClass") {
			class = string(v[len(v)-1])
		}
	}
	parent := parentDN(key)
	if _, ok := f.objs[parent]; !ok {
		return &CodeError{Code: CodeNoSuchObject, Msg: "no parent"}
	}
	if class == f.failAdd || !slices.ContainsFunc(f.canMake[parent], func(c string) bool { return strings.EqualFold(c, class) }) {
		return &CodeError{Code: CodeInsufficientAccess, Msg: "insufficient access rights"}
	}
	e := Entry{DN: dn, Attrs: map[string][][]byte{}}
	for k, v := range attrs {
		e.Attrs[strings.ToLower(k)] = v
	}
	f.nextRID++
	sid, _ := SIDBytes(fmt.Sprintf("S-1-5-21-1-2-3-%d", f.nextRID))
	e.Attrs["objectsid"] = [][]byte{sid}
	f.objs[key] = e
	return nil
}

func (f *fakeDir) Modify(_ context.Context, dn string, op ModOp, attr string, vals [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, fmt.Sprintf("modify %d %s %s", op, attr, dn))
	e, ok := f.objs[strings.ToLower(dn)]
	if !ok {
		return &CodeError{Code: CodeNoSuchObject, Msg: "no such object"}
	}
	a := strings.ToLower(attr)
	eq := func(x []byte) func([]byte) bool {
		return func(y []byte) bool { return strings.EqualFold(string(x), string(y)) }
	}
	switch op {
	case ModAdd:
		for _, v := range vals {
			if slices.ContainsFunc(e.Attrs[a], eq(v)) {
				if a == "member" {
					return &CodeError{Code: CodeEntryAlreadyExists, Msg: "already a member"} // AD's choice
				}
				return &CodeError{Code: CodeAttributeOrValueExists, Msg: "exists"}
			}
			e.Attrs[a] = append(e.Attrs[a], v)
		}
	case ModDelete:
		for _, v := range vals {
			if !slices.ContainsFunc(e.Attrs[a], eq(v)) {
				if a == "member" {
					return &CodeError{Code: CodeUnwillingToPerform, Msg: "not a member"} // AD's choice
				}
				return &CodeError{Code: CodeNoSuchAttribute, Msg: "no such value"}
			}
			e.Attrs[a] = slices.DeleteFunc(e.Attrs[a], eq(v))
		}
	case ModReplace:
		e.Attrs[a] = vals
	}
	return nil
}

func (f *fakeDir) Delete(_ context.Context, dn string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "delete "+dn)
	key := strings.ToLower(dn)
	if _, ok := f.objs[key]; !ok {
		return &CodeError{Code: CodeNoSuchObject, Msg: "no such object"}
	}
	delete(f.objs, key)
	return nil
}

func (f *fakeDir) Close() error { return nil }
