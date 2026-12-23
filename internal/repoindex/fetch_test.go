package repoindex

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func fakeRepo(t *testing.T, deb []byte, tamper bool) (*httptest.Server, DebPackage, *Release) {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	sum := sha256.Sum256(deb)
	pkgs := "Package: hello\nVersion: 2.0\nArchitecture: amd64\nFilename: pool/main/h/hello/hello_2.0_amd64.deb\nSize: " +
		strconv.Itoa(len(deb)) + "\nSHA256: " + hex.EncodeToString(sum[:]) + "\n"
	zw.Write([]byte(pkgs))
	zw.Close()
	gsum := sha256.Sum256(gz.Bytes())
	rel := &Release{Files: map[string]ReleaseFile{"main/binary-amd64/Packages.gz": {
		Path: "main/binary-amd64/Packages.gz", Size: int64(gz.Len()), SHA256: hex.EncodeToString(gsum[:])}}}
	served := gz.Bytes()
	if tamper {
		served = append([]byte{}, served...)
		served[len(served)-5] ^= 0xff
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ubuntu/dists/noble/InRelease", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("signed")) })
	mux.HandleFunc("/ubuntu/dists/noble/main/binary-amd64/Packages.gz", func(w http.ResponseWriter, r *http.Request) { w.Write(served) })
	mux.HandleFunc("/ubuntu/pool/main/h/hello/hello_2.0_amd64.deb", func(w http.ResponseWriter, r *http.Request) {
		if tamper {
			w.Write(append([]byte("X"), deb[1:]...))
			return
		}
		w.Write(deb)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, DebPackage{Name: "hello", Filename: "pool/main/h/hello/hello_2.0_amd64.deb", Size: int64(len(deb)), SHA256: hex.EncodeToString(sum[:])}, rel
}

func TestFetchIndexesAndPackage(t *testing.T) {
	deb := []byte("pretend deb contents")
	srv, pkg, rel := fakeRepo(t, deb, false)
	f := &Fetcher{HTTP: srv.Client(), verify: func(_, _ []byte) (*Release, error) { return rel, nil }}
	idx, err := f.FetchIndexes(context.Background(), DebSource{BaseURL: srv.URL + "/ubuntu", Suite: "noble", Components: []string{"main"}, Arch: "amd64"})
	if err != nil || len(idx["noble/main"]) != 1 {
		t.Fatalf("%v %+v", err, idx)
	}
	var out bytes.Buffer
	if err := f.FetchPackage(context.Background(), srv.URL+"/ubuntu", idx["noble/main"][0], &out); err != nil || !bytes.Equal(out.Bytes(), deb) {
		t.Fatalf("package: %v", err)
	}
	_ = pkg
}

func TestFetchRejectsTamperedData(t *testing.T) {
	deb := []byte("pretend deb contents")
	srv, pkg, rel := fakeRepo(t, deb, true)
	f := &Fetcher{HTTP: srv.Client(), verify: func(_, _ []byte) (*Release, error) { return rel, nil }}
	if _, err := f.FetchIndexes(context.Background(), DebSource{BaseURL: srv.URL + "/ubuntu", Suite: "noble", Components: []string{"main"}, Arch: "amd64"}); err == nil {
		t.Fatal("tampered index accepted")
	}
	if err := f.FetchPackage(context.Background(), srv.URL+"/ubuntu", pkg, &bytes.Buffer{}); err == nil {
		t.Fatal("tampered package accepted")
	}
}

func TestFetchRejectsBadSignature(t *testing.T) {
	srv, _, _ := fakeRepo(t, []byte("x"), false)
	f := &Fetcher{HTTP: srv.Client(), Keyring: []byte("none")}
	if _, err := f.FetchIndexes(context.Background(), DebSource{BaseURL: srv.URL + "/ubuntu", Suite: "noble", Components: []string{"main"}, Arch: "amd64"}); err == nil {
		t.Fatal("unsigned InRelease accepted")
	}
}
