package repoindex

import (
	"context"
	"os"
	"testing"

	"github.com/wilminator/patchwright/internal/store"
)

func TestStoreSyncAndFind(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pg, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := store.RunGooseMigrations(ctx, pg.Pool(), Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Pool().Exec(ctx, `DELETE FROM repo_sources`)
	st := NewStore(pg.Pool())

	srv, _, rel := fakeRepo(t, []byte("deb"), false)
	src, err := st.AddSource(ctx, Source{Name: "test", BaseURL: srv.URL + "/ubuntu", Suite: "noble", Components: []string{"main"}, Arch: "amd64", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSource(ctx, Source{Name: "test", BaseURL: srv.URL, Suite: "x", Components: []string{"main"}, Arch: "amd64"}); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := st.AddSource(ctx, Source{Name: "bad", BaseURL: "ftp://x", Suite: "x", Components: []string{"main"}, Arch: "amd64"}); err == nil {
		t.Fatal("non-http url accepted")
	}
	f := &Fetcher{HTTP: srv.Client(), verify: func(_, _ []byte) (*Release, error) { return rel, nil }}
	if err := st.Sync(ctx, f, src); err != nil {
		t.Fatal(err)
	}
	idx, err := st.Packages(ctx, src.ID, "noble")
	if err != nil || len(idx["noble/main"]) != 1 {
		t.Fatalf("%v %+v", err, idx)
	}
	ups := FindDebUpdates([]InstalledPackage{{"hello", "1.0", "amd64"}}, idx)
	if len(ups) != 1 || ups[0].Available.Version != "2.0" {
		t.Fatalf("%+v", ups)
	}
	// A failing sync keeps the old list and records the error.
	bad := &Fetcher{HTTP: srv.Client(), Keyring: []byte("none")}
	if err := st.Sync(ctx, bad, src); err == nil {
		t.Fatal("expected sync failure")
	}
	idx, _ = st.Packages(ctx, src.ID, "noble")
	if len(idx["noble/main"]) != 1 {
		t.Fatal("package list lost after failed sync")
	}
	list, _ := st.ListSources(ctx, true)
	if len(list) != 1 {
		t.Fatalf("%+v", list)
	}
}
