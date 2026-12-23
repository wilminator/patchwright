package repoindex

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func readTD(t *testing.T, n string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyRealInRelease(t *testing.T) {
	rel, err := VerifyInRelease(readTD(t, "InRelease.noble-security"), readTD(t, "ubuntu-archive-keyring.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	if rel.Codename != "noble" || rel.Version != "24.04" {
		t.Fatalf("%+v", rel)
	}
	if f, ok := rel.Files["main/binary-amd64/Packages.gz"]; !ok || f.Size == 0 || len(f.SHA256) != 64 {
		t.Fatalf("Packages.gz entry: %+v", f)
	}
}

func TestTamperedInReleaseRejected(t *testing.T) {
	data := bytes.Replace(readTD(t, "InRelease.noble-security"), []byte("Codename: noble"), []byte("Codename: evil!"), 1)
	if _, err := VerifyInRelease(data, readTD(t, "ubuntu-archive-keyring.gpg")); err == nil {
		t.Fatal("tampered InRelease accepted")
	}
}

func TestWrongKeyringRejected(t *testing.T) {
	// A keyring with a different key must not validate the signature.
	if _, err := VerifyInRelease(readTD(t, "InRelease.noble-security"), []byte("not a keyring")); err == nil {
		t.Fatal("accepted without a valid keyring")
	}
}

func TestCheckFile(t *testing.T) {
	rel := &Release{Files: map[string]ReleaseFile{"x": {Path: "x", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}}
	if err := rel.CheckFile("x", strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	if rel.CheckFile("x", strings.NewReader("abd")) == nil || rel.CheckFile("y", strings.NewReader("abc")) == nil {
		t.Fatal("bad data accepted")
	}
}
