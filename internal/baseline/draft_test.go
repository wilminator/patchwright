package baseline

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

type draftServers struct{ fakeServers }

func (d draftServers) GetGroup(_ context.Context, id int64) (model.Group, error) {
	return model.Group{ID: id, ServerIDs: []int64{1, 2}}, nil
}

func newDraftService() *Service {
	return &Service{Servers: draftServers{fakeServers{
		srv: map[int64]model.Server{1: {ID: 1, Name: "web-01", OSFamily: "linux"}, 2: {ID: 2, Name: "web-02", OSFamily: "linux"}},
		pk: map[int64][]model.Package{
			1: {{Name: "curl", Version: "8.5.0", Arch: "amd64"}, {Name: "nginx", Version: "1.24.0", Arch: "amd64"}},
			2: {{Name: "curl", Version: "8.7.1", Arch: "amd64"}, {Name: "nginx", Version: "1.22.1", Arch: "amd64"}},
		},
		ups: map[int64][]model.Update{
			1: {{Name: "curl", NewVersion: "8.7.1", Arch: "amd64", Security: true}, {Name: "nginx", NewVersion: "1.26.0", Arch: "amd64"}},
			2: {{Name: "nginx", NewVersion: "1.25.4", Arch: "amd64"}, {Name: "KB5034441", KB: "KB5034441", Security: true}},
		},
	}}}
}

func names(d Draft) string {
	var out []string
	for _, e := range d.Entries {
		out = append(out, e.Name+"="+e.Version)
	}
	return strings.Join(out, ",")
}

func TestDraftCapture(t *testing.T) {
	d, err := newDraftService().MakeDraft(context.Background(), DraftRequest{Mode: DraftCapture, GroupIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(d); got != "curl=8.7.1,nginx=1.24.0" || d.OSFamily != "linux" || d.Servers != 2 || d.Kind != KindStandard {
		t.Errorf("capture: %s family=%s servers=%d kind=%s", got, d.OSFamily, d.Servers, d.Kind)
	}
	d, _ = newDraftService().MakeDraft(context.Background(), DraftRequest{Mode: DraftCapture, ServerIDs: []int64{1}, Names: []string{"ng*"}})
	if got := names(d); got != "nginx=1.24.0" {
		t.Errorf("names filter: %s", got)
	}
	if _, err := newDraftService().MakeDraft(context.Background(), DraftRequest{Mode: DraftCapture}); err == nil {
		t.Error("a capture without targets must fail")
	}
}

func TestDraftRules(t *testing.T) {
	svc := newDraftService()
	ctx := context.Background()
	d, err := svc.MakeDraft(ctx, DraftRequest{Mode: DraftRule, Rule: RuleLatest, GroupIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(d); got != "KB5034441=KB5034441,curl=8.7.1,nginx=1.26.0" {
		t.Errorf("latest: %s", got)
	}
	d, _ = svc.MakeDraft(ctx, DraftRequest{Mode: DraftRule, Rule: RuleSecurity, GroupIDs: []int64{1}})
	if got := names(d); got != "KB5034441=KB5034441,curl=8.7.1" {
		t.Errorf("security: %s", got)
	}
	d, err = svc.MakeDraft(ctx, DraftRequest{Mode: DraftRule, Rule: RulePackages, GroupIDs: []int64{1}, Packages: []string{"nginx=1.25.4", "openssl", "curl=9.9"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(d); got != "nginx=1.25.4" || len(d.Skipped) != 2 || d.Skipped[0].Name != "curl" || d.Skipped[1].Name != "openssl" {
		t.Errorf("packages: %s skipped=%v", got, d.Skipped)
	}
	if _, err := svc.MakeDraft(ctx, DraftRequest{Mode: DraftRule, Rule: "newest", GroupIDs: []int64{1}}); err == nil {
		t.Error("unknown rule must fail")
	}
}

func TestDraftScreen(t *testing.T) {
	d, err := newDraftService().MakeDraft(context.Background(), DraftRequest{Mode: DraftScreen, GroupIDs: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != KindMinimum || names(d) != "curl=8.7.1,nginx=1.24.0" {
		t.Fatalf("screen: %s kind=%s", names(d), d.Kind)
	}
	var got []string
	for _, s := range d.Shortfalls {
		got = append(got, fmt.Sprintf("%s %s %s<%s", s.Server, s.Name, s.Installed, s.Floor))
	}
	if strings.Join(got, "|") != "web-01 curl 8.5.0<8.7.1|web-02 nginx 1.22.1<1.24.0" {
		t.Errorf("shortfalls: %v", got)
	}
}

func TestParseImport(t *testing.T) {
	es, err := ParseImport("csv", "name,version,arch\ncurl,8.5.0,amd64\n# note\nnginx, 1.24.0\n")
	if err != nil || len(es) != 2 || es[0].Arch != "amd64" || es[1].Version != "1.24.0" {
		t.Errorf("csv: %v %v", es, err)
	}
	es, err = ParseImport("json", `[{"name":"curl","version":"8.5.0"}]`)
	if err != nil || len(es) != 1 {
		t.Errorf("json: %v %v", es, err)
	}
	es, err = ParseImport("json", `{"entries":[{"name":"curl","version":"8.5.0"}]}`)
	if err != nil || len(es) != 1 {
		t.Errorf("json wrapper: %v %v", es, err)
	}
	for _, bad := range [][2]string{{"csv", "curl\n"}, {"json", "{}"}, {"xml", "x"}, {"csv", "  "}} {
		if _, err := ParseImport(bad[0], bad[1]); err == nil {
			t.Errorf("%v should fail", bad)
		}
	}
}

func TestPGPublishAndApprove(t *testing.T) {
	url := os.Getenv("PATCHWRIGHT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PATCHWRIGHT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("blp_%d", time.Now().UnixNano())
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg, _ := pgxpool.ParseConfig(url)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, q := range []string{
		"CREATE TABLE servers (id bigserial PRIMARY KEY)", "CREATE TABLE groups (id bigserial PRIMARY KEY)",
		"INSERT INTO servers DEFAULT VALUES", "INSERT INTO groups DEFAULT VALUES", "INSERT INTO groups DEFAULT VALUES",
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunGooseMigrations(ctx, pool, Migrations, "migrations", MigrationsTable); err != nil {
		t.Fatal(err)
	}
	st := NewStore(pool)
	svc := &Service{Store: st}
	auto, _ := st.CreateBaseline(ctx, Baseline{Name: "auto", Kind: KindStandard}, []Entry{{Name: "curl", Version: "8.5.0"}}, "")
	gated, _ := st.CreateBaseline(ctx, Baseline{Name: "gated", Kind: KindStandard}, []Entry{{Name: "curl", Version: "8.5.0"}}, "")
	other, _ := st.CreateBaseline(ctx, Baseline{Name: "other", Kind: KindStandard}, []Entry{{Name: "curl", Version: "8.5.0"}}, "")
	g1, g2 := int64(1), int64(2)
	for _, c := range []struct {
		id    int64
		group *int64
		appr  bool
	}{{auto.ID, &g1, false}, {gated.ID, &g1, true}, {other.ID, &g2, false}} {
		if _, err := st.SetPublishing(ctx, c.id, c.group, c.appr); err != nil {
			t.Fatal(err)
		}
	}
	installed := []model.Update{{Name: "curl", NewVersion: "8.7.1"}, {Name: "nginx", NewVersion: "1.26.0"}}

	pub, err := svc.PublishFromDeployment(ctx, 42, []int64{g1}, installed)
	if err != nil || len(pub) != 2 {
		t.Fatalf("publish: %v %v", pub, err)
	}
	a, _ := st.GetBaseline(ctx, auto.ID)
	g, _ := st.GetBaseline(ctx, gated.ID)
	o, _ := st.GetBaseline(ctx, other.ID)
	if a.LatestRev != 2 || a.PendingRevs != 0 {
		t.Errorf("auto: latest %d pending %d", a.LatestRev, a.PendingRevs)
	}
	if g.LatestRev != 1 || g.PendingRevs != 1 || !g.RequireApproval || g.SourceGroupID == nil {
		t.Errorf("gated: latest %d pending %d", g.LatestRev, g.PendingRevs)
	}
	if o.LatestRev != 1 {
		t.Error("a baseline sourced from another group must not change")
	}
	if r, _ := st.GetRevision(ctx, gated.ID, 0); r.Rev != 1 {
		t.Errorf("a revision waiting for approval must not be used, got rev %d", r.Rev)
	}
	if none, err := svc.PublishFromDeployment(ctx, 43, []int64{g1}, nil); err != nil || len(none) != 0 {
		t.Errorf("an empty install publishes nothing: %v %v", none, err)
	}
	if err := st.ApproveRevision(ctx, gated.ID, 2, "mike"); err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveRevision(ctx, gated.ID, 2, "mike"); err == nil {
		t.Error("approving twice must fail")
	}
	if r, _ := st.GetRevision(ctx, gated.ID, 0); r.Rev != 2 || r.ApprovedBy != "mike" || len(r.Entries) != 2 {
		t.Errorf("approved revision: %+v", r)
	}
	pub, _ = svc.PublishFromDeployment(ctx, 44, []int64{g1}, installed)
	if len(pub) != 2 {
		t.Fatal(pub)
	}
	if err := st.RejectRevision(ctx, gated.ID, 3); err != nil {
		t.Fatal(err)
	}
	if err := st.RejectRevision(ctx, gated.ID, 2); err == nil {
		t.Error("an approved revision must not be rejected")
	}
}
