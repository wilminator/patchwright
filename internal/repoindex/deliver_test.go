package repoindex

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/jobs"
)

type memCache struct{ files map[string][]byte }

func (m *memCache) Has(_ context.Context, sha string) (bool, error) {
	_, ok := m.files[sha]
	return ok, nil
}
func (m *memCache) Store(_ context.Context, f jobs.CacheFile, r io.Reader) error {
	b, err := io.ReadAll(r)
	m.files[f.SHA256] = b
	return err
}
func (m *memCache) Open(_ context.Context, sha string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.files[sha])), nil
}
func (m *memCache) Ref(context.Context, int64, int, []jobs.CacheFile) error { return nil }
func (m *memCache) Staged(context.Context, int64, int64, int, int, int, []string) error {
	return nil
}

func TestDeliver(t *testing.T) {
	deb := []byte("pretend deb contents")
	srv, pkg, _ := fakeRepo(t, deb, false)
	svc := &Service{HTTP: &Fetcher{HTTP: srv.Client()}}
	up := ServerUpdate{Name: "hello", Arch: "amd64", Version: "2.0", Filename: pkg.Filename, SizeBytes: pkg.Size, SHA256: pkg.SHA256, BaseURL: srv.URL + "/ubuntu"}
	cache := &memCache{files: map[string][]byte{}}
	files, err := svc.Deliver(context.Background(), cache, []ServerUpdate{up}, []string{"hello"})
	if err != nil || len(files) != 1 || files[0].Name != "hello_2.0_amd64.deb" || !bytes.Equal(cache.files[pkg.SHA256], deb) {
		t.Fatalf("%v %+v", err, files)
	}
	// Already cached: no second download, even if the mirror is gone.
	srv.Close()
	if _, err := svc.Deliver(context.Background(), cache, []ServerUpdate{up}, []string{"hello"}); err != nil {
		t.Fatalf("cached file fetched again: %v", err)
	}
	if _, err := svc.Deliver(context.Background(), cache, []ServerUpdate{up}, []string{"nope"}); err == nil {
		t.Fatal("unknown package accepted")
	}
	if _, err := svc.Deliver(context.Background(), cache, nil, nil); err == nil {
		t.Fatal("empty request accepted")
	}
}

func TestDeliverRejectsTamperedFile(t *testing.T) {
	deb := []byte("pretend deb contents")
	srv, pkg, _ := fakeRepo(t, deb, true)
	svc := &Service{HTTP: &Fetcher{HTTP: srv.Client()}}
	up := ServerUpdate{Name: "hello", Arch: "amd64", Version: "2.0", Filename: pkg.Filename, SizeBytes: pkg.Size, SHA256: pkg.SHA256, BaseURL: srv.URL + "/ubuntu"}
	cache := &memCache{files: map[string][]byte{}}
	_, err := svc.Deliver(context.Background(), cache, []ServerUpdate{up}, []string{"hello"})
	if err == nil || !strings.Contains(err.Error(), "checksum") || len(cache.files) != 0 {
		t.Fatalf("tampered file cached: %v", err)
	}
}
