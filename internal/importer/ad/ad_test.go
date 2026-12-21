package ad

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/model"
)

// fakeSearcher serves entries in pages and checks the cookie protocol.
type fakeSearcher struct {
	t       *testing.T
	entries []Entry
	calls   int
	closed  bool
	bases   []string
}

func (f *fakeSearcher) SearchPage(_ context.Context, base, filter string, attrs []string, size uint32, cookie []byte) ([]Entry, []byte, error) {
	f.calls++
	f.bases = append(f.bases, base)
	if filter != DefaultFilter || size != PageSize || len(attrs) != len(Attributes) {
		f.t.Errorf("unexpected search %q size %d attrs %v", filter, size, attrs)
	}
	start := 0
	if len(cookie) > 0 {
		start, _ = strconv.Atoi(string(cookie))
	}
	const page = 2 // tiny pages so paging is exercised
	end := min(start+page, len(f.entries))
	var next []byte
	if end < len(f.entries) {
		next = []byte(strconv.Itoa(end))
	}
	return f.entries[start:end], next, nil
}

func (f *fakeSearcher) Close() error { f.closed = true; return nil }

func fileTime(t time.Time) string {
	return strconv.FormatInt(t.UnixNano()/100+116444736000000000, 10)
}

func entry(cn, dns, os, dn string, last time.Time, guid byte) Entry {
	g := make([]byte, 16)
	g[0], g[15] = guid, guid
	a := map[string][]string{"name": {cn}, "operatingsystem": {os}}
	if dns != "" {
		a["dnshostname"] = []string{dns}
	}
	if !last.IsZero() {
		a["lastlogontimestamp"] = []string{fileTime(last)}
	}
	return Entry{DN: dn, Attrs: a, GUID: g}
}

func TestEnumeratePagingAndMapping(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	recent := now.Add(-24 * time.Hour)
	fs := &fakeSearcher{t: t, entries: []Entry{
		entry("WEB01", "web01.corp.example.com", "Windows Server 2022 Standard", "CN=WEB01,OU=Web,OU=Servers,DC=corp,DC=example,DC=com", recent, 1),
		entry("LNX01", "lnx01.corp.example.com", "Red Hat Enterprise Linux", "CN=LNX01,OU=Servers,DC=corp,DC=example,DC=com", recent, 2),
		entry("OLD01", "old01.corp.example.com", "Windows Server 2012 R2", "CN=OLD01,CN=Computers,DC=corp,DC=example,DC=com", now.Add(-200*24*time.Hour), 3),
		entry("MAC01", "", "macOS", "CN=MAC01,CN=Computers,DC=corp,DC=example,DC=com", recent, 4),
		entry("NEVER", "never.corp.example.com", "Windows 11 Enterprise", "CN=NEVER,CN=Computers,DC=corp,DC=example,DC=com", time.Time{}, 5),
	}}
	s := New(Settings{URL: "ldaps://dc1", BaseDN: "DC=corp,DC=example,DC=com", StaleDays: 90, OUGroups: "path", OUTags: true, Tags: []string{"ad"}},
		func(context.Context) (string, string, error) { return "CORP\\svc", "pw", nil },
		func(_ context.Context, _ Settings, u, p string) (Searcher, error) {
			if u != "CORP\\svc" || p != "pw" {
				t.Errorf("bind %q %q", u, p)
			}
			return fs, nil
		})
	s.now = func() time.Time { return now }
	cs, err := s.Enumerate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fs.calls != 3 || !fs.closed {
		t.Errorf("calls %d closed %v", fs.calls, fs.closed)
	}
	if len(cs) != 3 { // OLD01 and NEVER are stale
		t.Fatalf("got %d: %+v", len(cs), cs)
	}
	web := cs[0]
	if web.Name != "web01" || web.Address != "web01.corp.example.com" || web.OSFamily != "windows" ||
		strings.Join(web.Transports, ",") != "winrm" || web.Origin != "ad" ||
		strings.Join(web.Groups, ",") != "Servers/Web" || strings.Join(web.Tags, ",") != "ad,ou:Servers/Web" ||
		web.SourceID != "00000001-0000-0000-0000-000000000001" || web.Key != web.SourceID {
		t.Errorf("web01: %+v", web)
	}
	if lnx := cs[1]; lnx.OSFamily != "linux" || strings.Join(lnx.Transports, ",") != "ssh" {
		t.Errorf("lnx01: %+v", lnx)
	}
	if mac := cs[2]; mac.OSFamily != "" || len(mac.Transports) != 0 || mac.Address != "mac01" {
		t.Errorf("mac01: %+v", mac)
	}
}

func TestOUsSearchedSeparately(t *testing.T) {
	fs := &fakeSearcher{t: t}
	s := New(Settings{URL: "ldaps://dc1", OUs: []string{"OU=A,DC=x", "OU=B,DC=x"}},
		func(context.Context) (string, string, error) { return "u", "p", nil },
		func(context.Context, Settings, string, string) (Searcher, error) { return fs, nil })
	if _, err := s.Enumerate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(fs.bases, "|") != "OU=A,DC=x|OU=B,DC=x" {
		t.Errorf("bases %v", fs.bases)
	}
}

func TestHelpers(t *testing.T) {
	if p, l := OUPath("CN=X,OU=Web,OU=Servers,DC=corp,DC=com"); p != "Servers/Web" || l != "Web" {
		t.Errorf("OUPath %q %q", p, l)
	}
	if p, _ := OUPath("CN=X,DC=corp,DC=com"); p != "" {
		t.Errorf("no OU: %q", p)
	}
	ts := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	if got := FileTime(fileTime(ts)); !got.Equal(ts) {
		t.Errorf("FileTime %v", got)
	}
	if !FileTime("0").IsZero() || !FileTime("garbage").IsZero() {
		t.Error("FileTime zero cases")
	}
	// Windows shows this objectGUID as {01020304-0506-0708-090a-0b0c0d0e0f10}
	// for bytes 04 03 02 01 06 05 08 07 09 0a ...
	b := []byte{4, 3, 2, 1, 6, 5, 8, 7, 9, 10, 11, 12, 13, 14, 15, 16}
	if g := GUIDString(b); g != "01020304-0506-0708-090a-0b0c0d0e0f10" {
		t.Errorf("GUID %s", g)
	}
	for os, want := range map[string]string{"Windows Server 2025 Datacenter": "windows", "Ubuntu": "linux", "SUSE Linux Enterprise": "linux", "Samba": "linux", "macOS": "", "": ""} {
		if OSFamily(os) != want {
			t.Errorf("OSFamily(%q)", os)
		}
	}
}

func TestBuildValidation(t *testing.T) {
	cred := int64(1)
	env := importer.Env{Credential: func(context.Context, int64) (model.Credential, model.Secret, error) {
		return model.Credential{Name: "svc"}, model.Secret{Password: "x"}, nil
	}}
	build := func(settings string, credID *int64) error {
		_, err := Build(context.Background(), importer.SourceConfig{Kind: "ad", Settings: json.RawMessage(settings), CredentialID: credID}, env)
		return err
	}
	ok := `{"url":"ldaps://dc1.corp","base_dn":"DC=corp,DC=com"}`
	if err := build(ok, &cred); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"url":"ldap://dc1","base_dn":"DC=corp"}`, // plaintext
		`{"url":"ldaps://dc1","start_tls":true,"base_dn":"DC=corp"}`,
		`{"url":"http://dc1","base_dn":"DC=corp"}`,
		`{"url":"ldaps://dc1"}`,
		`{"url":"ldaps://dc1","base_dn":"not a dn"}`,
		`{"url":"ldaps://dc1","base_dn":"DC=corp","filter":"(broken"}`,
		`{"url":"ldaps://dc1","base_dn":"DC=corp","ou_groups":"tree"}`,
		`{"url":"ldaps://dc1","base_dn":"DC=corp","ca_cert_pem":"nope"}`,
		`{"url":"ldaps://dc1","base_dn":"DC=corp","typo":1}`,
	} {
		if err := build(bad, &cred); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if err := build(`{"url":"ldap://dc1","start_tls":true,"base_dn":"DC=corp"}`, &cred); err != nil {
		t.Errorf("starttls: %v", err)
	}
	if err := build(ok, nil); err == nil {
		t.Error("accepted missing credential")
	}
}

// Samba/winbind joins report operatingSystem "Samba" or leave it blank; the
// first must read as Linux, the second needs assume_os.
func TestWinbindJoinedComputers(t *testing.T) {
	mk := func(settings Settings, os string) importer.Candidate {
		s := New(settings, nil, nil)
		e := Entry{DN: "CN=lnx02,OU=Linux,DC=corp,DC=com", Attrs: map[string][]string{"name": {"LNX02"}, "dnshostname": {"lnx02.corp.com"}}}
		if os != "" {
			e.Attrs["operatingsystem"] = []string{os}
		}
		c, ok := s.Map(e)
		if !ok {
			t.Fatal("skipped")
		}
		return c
	}
	if c := mk(Settings{}, "Samba"); c.OSFamily != "linux" || strings.Join(c.Transports, ",") != "ssh" {
		t.Errorf("Samba: %+v", c)
	}
	if c := mk(Settings{}, ""); c.OSFamily != "" || len(c.Transports) != 0 {
		t.Errorf("blank without assume_os: %+v", c)
	}
	if c := mk(Settings{AssumeOS: "linux"}, ""); c.OSFamily != "linux" || strings.Join(c.Transports, ",") != "ssh" {
		t.Errorf("blank with assume_os: %+v", c)
	}
	// A recognised OS wins over the assumption.
	if c := mk(Settings{AssumeOS: "linux"}, "Windows Server 2022"); c.OSFamily != "windows" {
		t.Errorf("windows kept: %+v", c)
	}
	bad := Settings{URL: "ldaps://dc", BaseDN: "DC=x", AssumeOS: "macos"}
	if err := bad.validate(); err == nil {
		t.Error("assume_os macos accepted")
	}
}

func TestDiscoverDCs(t *testing.T) {
	orig := lookupSRV
	defer func() { lookupSRV = orig }()
	var asked string
	lookupSRV = func(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
		asked = service + "/" + proto + "/" + name
		return "", []*net.SRV{{Target: "dc1.avc.edu.", Port: 389}, {Target: "dc2.avc.edu.", Port: 389}}, nil
	}
	got, err := discoverDCs(context.Background(), Settings{URL: "ldaps://avc.edu"})
	if err != nil {
		t.Fatal(err)
	}
	if asked != "ldap/tcp/dc._msdcs.avc.edu" || len(got) != 2 || got[0] != "ldaps://dc1.avc.edu:636" {
		t.Fatalf("asked %q got %v", asked, got)
	}
	if _, err := discoverDCs(context.Background(), Settings{URL: "ldaps://avc.edu", Site: "Lancaster"}); err != nil || asked != "ldap/tcp/Lancaster._sites.dc._msdcs.avc.edu" {
		t.Fatalf("site lookup: %q %v", asked, err)
	}
	lookupSRV = func(context.Context, string, string, string) (string, []*net.SRV, error) {
		return "", nil, errors.New("nxdomain")
	}
	if _, err := discoverDCs(context.Background(), Settings{URL: "ldaps://avc.edu"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestSeveralURLs(t *testing.T) {
	s := Settings{URL: "ldaps://dc1.avc.edu\nldaps://dc2.avc.edu:636, ldaps://dc3.avc.edu", BaseDN: "DC=avc,DC=edu"}
	if got := s.urlList(); len(got) != 3 || got[1] != "ldaps://dc2.avc.edu:636" {
		t.Fatalf("urlList = %v", got)
	}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	s.URL = "ldaps://dc1.avc.edu ldap://dc2.avc.edu"
	if err := s.validate(); err == nil {
		t.Fatal("a plain ldap:// entry must be refused")
	}
	s = Settings{URL: "ldaps://a.avc.edu ldaps://b.avc.edu", DiscoverDCs: true, BaseDN: "DC=avc,DC=edu"}
	if err := s.validate(); err == nil {
		t.Fatal("discover_dcs with two URLs must be refused")
	}
	s = Settings{URL: "ldaps://dc1.avc.edu", BaseDN: "DC=avc,DC=edu", OUs: []string{"OU=Servers,OU=Prod,DC=avc,DC=edu"}}
	if err := s.validate(); err != nil {
		t.Fatalf("an OU DN with commas must validate: %v", err)
	}
}
