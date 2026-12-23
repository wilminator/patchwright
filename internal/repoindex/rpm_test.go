package repoindex

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/openpgp"       //nolint:staticcheck
	"golang.org/x/crypto/openpgp/armor" //nolint:staticcheck
)

const primarySample = `<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="3">
<package type="rpm">
  <name>bash</name>
  <arch>x86_64</arch>
  <version epoch="0" ver="5.1.8" rel="9.el9_4"/>
  <checksum type="sha256" pkgid="YES">aaaa</checksum>
  <summary>The GNU Bourne Again shell</summary>
  <size package="1788704" installed="7586404" archive="7600000"/>
  <location href="Packages/b/bash-5.1.8-9.el9_4.x86_64.rpm"/>
  <format><rpm:provides><rpm:entry name="bash"/></rpm:provides></format>
</package>
<package type="rpm">
  <name>openssh-server</name>
  <arch>x86_64</arch>
  <version epoch="1" ver="9.6p1" rel="1.el9"/>
  <checksum type="sha256" pkgid="YES">bbbb</checksum>
  <size package="450000" installed="1" archive="1"/>
  <location href="Packages/o/openssh-server-9.6p1-1.el9.x86_64.rpm"/>
</package>
<package type="rpm">
  <name>old-md5-only</name><arch>noarch</arch><version epoch="0" ver="1" rel="1"/>
  <checksum type="md5" pkgid="YES">cccc</checksum><size package="1"/><location href="x.rpm"/>
</package>
</metadata>`

func TestParseRPMPrimaryAndFind(t *testing.T) {
	pk, err := ParseRPMPrimary(strings.NewReader(primarySample))
	if err != nil || len(pk) != 2 {
		t.Fatalf("%v %+v", err, pk)
	}
	if pk[0].Version != "5.1.8-9.el9_4" || pk[1].Version != "1:9.6p1-1.el9" || pk[0].Size != 1788704 || pk[0].SHA256 != "aaaa" {
		t.Fatalf("%+v", pk)
	}
	ups := FindRPMUpdates([]InstalledPackage{
		{"bash", "5.1.8-9.el9", "x86_64"},             // older release
		{"openssh-server", "1:9.6p1-1.el9", "x86_64"}, // same
		{"bash", "5.1.8-9.el9", "i686"},               // other arch: no match
	}, pk)
	if len(ups) != 1 || ups[0].Name != "bash" || ups[0].Available.Version != "5.1.8-9.el9_4" {
		t.Fatalf("%+v", ups)
	}
}

func TestParseRepomd(t *testing.T) {
	p, err := ParseRepomd([]byte(`<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="filelists"><checksum type="sha256">f</checksum><location href="repodata/f.gz"/></data>
<data type="primary"><checksum type="sha256">abc</checksum><open-checksum type="sha256">def</open-checksum><location href="repodata/abc-primary.xml.gz"/><size>12</size></data></repomd>`))
	if err != nil || p.Href != "repodata/abc-primary.xml.gz" || p.SHA256 != "abc" || p.Size != 12 {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err := ParseRepomd([]byte(`<repomd></repomd>`)); err == nil {
		t.Fatal("repomd without primary accepted")
	}
}

// signedRepo serves a repository whose repomd.xml is signed by a freshly
// generated key. It returns the server and the armored public key.
func signedRepo(t *testing.T, tamperPrimary bool) (*httptest.Server, []byte) {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(primarySample))
	zw.Close()
	sum := sha256.Sum256(gz.Bytes())
	md := `<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><checksum type="sha256">` +
		hex.EncodeToString(sum[:]) + `</checksum><location href="repodata/primary.xml.gz"/><size>` +
		itoa(gz.Len()) + `</size></data></repomd>`
	ent, err := openpgp.NewEntity("repo", "", "repo@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, ent, strings.NewReader(md), nil); err != nil {
		t.Fatal(err)
	}
	var pub bytes.Buffer
	aw, _ := armor.Encode(&pub, openpgp.PublicKeyType, nil)
	ent.Serialize(aw)
	aw.Close()
	served := gz.Bytes()
	if tamperPrimary {
		served = append([]byte{}, served...)
		served[len(served)-6] ^= 0xff
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/repo/repodata/repomd.xml", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(md)) })
	mux.HandleFunc("/repo/repodata/repomd.xml.asc", func(w http.ResponseWriter, r *http.Request) { w.Write(sig.Bytes()) })
	mux.HandleFunc("/repo/repodata/primary.xml.gz", func(w http.ResponseWriter, r *http.Request) { w.Write(served) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, pub.Bytes()
}

func itoa(n int) string {
	return strings.TrimSpace(strings.Join(strings.Fields(string(rune('0'+0))), "")) + fmtInt(n)
}

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestFetchRPMIndexVerified(t *testing.T) {
	srv, key := signedRepo(t, false)
	f := &Fetcher{HTTP: srv.Client(), Keyring: key}
	pk, err := f.FetchRPMIndex(context.Background(), RPMSource{BaseURL: srv.URL + "/repo"})
	if err != nil || len(pk) != 2 {
		t.Fatalf("%v %+v", err, pk)
	}
}

func TestFetchRPMIndexRejects(t *testing.T) {
	srv, key := signedRepo(t, false)
	other, _ := signedRepo(t, false)
	_ = other
	// Wrong key: the signature does not verify.
	otherKey := func() []byte { _, k := signedRepo(t, false); return k }()
	if _, err := (&Fetcher{HTTP: srv.Client(), Keyring: otherKey}).FetchRPMIndex(context.Background(), RPMSource{BaseURL: srv.URL + "/repo"}); err == nil {
		t.Fatal("signature by another key accepted")
	}
	// Tampered primary index: checksum mismatch.
	bad, key2 := signedRepo(t, true)
	if _, err := (&Fetcher{HTTP: bad.Client(), Keyring: key2}).FetchRPMIndex(context.Background(), RPMSource{BaseURL: bad.URL + "/repo"}); err == nil {
		t.Fatal("tampered index accepted")
	}
	_ = key
}
