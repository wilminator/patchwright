package repoindex

import (
	"context"
	"os"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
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
	src, err := st.AddSource(ctx, Source{Name: "test", BaseURL: srv.URL + "/ubuntu", Suite: "noble", Components: []string{"main"}, Arch: "amd64", OSID: "ubuntu", OSVersion: "24.04", Keyring: "ubuntu", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddSource(ctx, Source{Name: "test", BaseURL: srv.URL, Suite: "x", Components: []string{"main"}, Arch: "amd64", OSID: "ubuntu", OSVersion: "24.04", Keyring: "ubuntu"}); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := st.AddSource(ctx, Source{Name: "bad", BaseURL: "ftp://x", Suite: "x", Components: []string{"main"}, Arch: "amd64", OSID: "ubuntu", OSVersion: "24.04", Keyring: "ubuntu"}); err == nil {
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
	svc := &Service{Store: st}
	got, err := svc.UpdatesFor(ctx, model.Server{OSID: "ubuntu", OSVersion: "24.04"}, []model.Package{{Name: "hello", Version: "1.0", Arch: "amd64", Source: "dpkg"}})
	if err != nil || len(got) != 1 || got[0].Available != "2.0" {
		t.Fatalf("UpdatesFor: %v %+v", err, got)
	}
	if got, _ := svc.UpdatesFor(ctx, model.Server{OSID: "ubuntu", OSVersion: "22.04"}, []model.Package{{Name: "hello", Version: "1.0", Arch: "amd64", Source: "dpkg"}}); len(got) != 0 {
		t.Fatalf("other release got updates: %+v", got)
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

func TestRPMSourceSyncAndUpdates(t *testing.T) {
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
	srv, key := signedRepo(t, false)

	if _, err := st.AddSource(ctx, Source{Name: "nokey", Kind: "rpm", BaseURL: srv.URL + "/repo", Arch: "x86_64", OSID: "almalinux", OSVersion: "9"}); err == nil {
		t.Fatal("rpm source without a key accepted")
	}
	src, err := st.AddSource(ctx, Source{Name: "alma-baseos", Kind: "rpm", BaseURL: srv.URL + "/repo", Arch: "x86_64",
		OSID: "almalinux", OSVersion: "9", KeyringPEM: string(key), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{Store: st}
	if err := svc.SyncSource(ctx, src); err != nil {
		t.Fatal(err)
	}
	got, err := svc.UpdatesFor(ctx, model.Server{OSID: "almalinux", OSVersion: "9"},
		[]model.Package{{Name: "bash", Version: "5.1.8-9.el9", Arch: "x86_64", Source: "rpm"}})
	if err != nil || len(got) != 1 || got[0].Available != "5.1.8-9.el9_4" || got[0].Format != "rpm" {
		t.Fatalf("%v %+v", err, got)
	}
	// A key that did not sign the repository makes the sync fail and be recorded.
	_, other := signedRepo(t, false)
	bad, err := st.AddSource(ctx, Source{Name: "wrongkey", Kind: "rpm", BaseURL: srv.URL + "/repo", Arch: "x86_64",
		OSID: "almalinux", OSVersion: "9", KeyringPEM: string(other), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SyncSource(ctx, bad); err == nil {
		t.Fatal("repository signed by another key accepted")
	}
	_, _ = pg.Pool().Exec(ctx, `DELETE FROM repo_sources`)
}
