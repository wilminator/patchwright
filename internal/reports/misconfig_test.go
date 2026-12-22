package reports

import (
	"context"
	"testing"

	"github.com/wilminator/patchwright/internal/baseline"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/store"
)

func TestMisconfigurations(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pool := f.pg.Pool()
	_, _ = pool.Exec(ctx, `DROP TABLE IF EXISTS baseline_staging, baseline_cache_refs, baseline_cache_files, baseline_native_locks, baseline_runs, baseline_holds, baseline_assignments, baseline_revisions, baselines CASCADE`)
	_, _ = pool.Exec(ctx, `DROP TABLE IF EXISTS goose_baseline_reports_test`)
	if err := store.RunGooseMigrations(ctx, pool, baseline.Migrations, "migrations", "goose_baseline_reports_test"); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// web1 runs Ubuntu 26.04 (the "test" side), db1 Ubuntu 24.04 ("prod").
	exec(`UPDATE servers SET os_family='linux', os_id='ubuntu', os_version='26.04', os_name='Ubuntu 26.04 LTS' WHERE id=$1`, f.web)
	exec(`UPDATE servers SET os_family='linux', os_id='ubuntu', os_version='24.04', os_name='Ubuntu 24.04 LTS' WHERE id=$1`, f.db)
	// Both servers have an ssh transport; give db1 no credential at all and web1 one.
	exec(`UPDATE servers SET transports='{ssh}', credential_id=NULL`)
	exec(`INSERT INTO credentials (id, name, kind, ciphertext, wrapped_key) VALUES (1, 'c', 'ssh_password', '\x00', '\x00') ON CONFLICT DO NOTHING`)
	exec(`UPDATE servers SET credential_id=1 WHERE id=$1`, f.web)

	// A baseline scoped to 26.04 assigned to the "db" group, and an unscoped
	// one built for 24.04 assigned to both groups.
	exec(`INSERT INTO baselines (id, name, kind, os_family, os_release) VALUES (1,'test-26','standard','linux','ubuntu 26.04'), (2,'web-24','standard','','')`)
	exec(`INSERT INTO baseline_revisions (baseline_id, rev, entries, approved) VALUES
		(1, 1, '[{"name":"openssl","version":"3.0.13"}]', true),
		(2, 1, '[{"name":"openssl","version":"3.0.13-0ubuntu3.4~24.04"}]', true)`)
	exec(`INSERT INTO baseline_assignments (baseline_id, group_id) VALUES (1, $1), (2, $1), (2, $2)`, f.g2, f.g1)
	// An HA group of one node.
	exec(`UPDATE groups SET ha_cluster = true, redundancy = 'N+1' WHERE id = $1`, f.g2)

	p := f.json(admin, "/api/v1/reports/misconfigurations")
	kinds := map[string][]string{}
	for _, it := range p.Items {
		k, _ := it["kind"].(string)
		n, _ := it["server_name"].(string)
		if n == "" {
			n, _ = it["group_name"].(string)
		}
		if n == "" {
			n, _ = it["baseline_name"].(string)
		}
		kinds[k] = append(kinds[k], n)
	}
	want := map[string]int{
		"baseline_not_applicable":    1, // test-26 on the 24.04 server
		"baseline_applies_to_nobody": 1, // test-26 follows only db1
		"baseline_entries_foreign":   1, // web-24 on the 26.04 server
		"baseline_unscoped":          1,
		"server_no_credential":       1,
		"ha_redundancy":              0,
	}
	for k, n := range want {
		if len(kinds[k]) != n {
			t.Errorf("%s: got %v, want %d (all: %v)", k, kinds[k], n, kinds)
		}
	}
	if p.Summary["error"] == 0 || p.Summary["warning"] == 0 {
		t.Errorf("summary = %v", p.Summary)
	}

	// Filters and scope: a viewer of the web group sees only rows about web.
	if got := f.json(admin, "/api/v1/reports/misconfigurations?severity=error"); len(got.Items) != p.Summary["error"] {
		t.Errorf("severity filter: %d rows, summary %v", len(got.Items), p.Summary)
	}
	for _, it := range f.json(f.webViewer(), "/api/v1/reports/misconfigurations").Items {
		if n, _ := it["server_name"].(string); n == "db1" {
			t.Errorf("web viewer sees db1 row: %v", it)
		}
		if it["server_id"] == nil && it["group_id"] == nil {
			t.Errorf("scoped viewer sees a global row: %v", it)
		}
	}
	if rows := f.csv(admin, "/api/v1/reports/misconfigurations?format=csv"); len(rows) != len(p.Items)+1 {
		t.Errorf("csv rows = %d", len(rows))
	}

	// A one-member HA group that needs a majority online can never reboot a node.
	exec(`UPDATE groups SET ha_cluster = true, redundancy = '50%+1' WHERE id = $1`, f.g1)
	exec(`DELETE FROM group_servers WHERE group_id = $1`, f.g1)
	exec(`INSERT INTO group_servers VALUES ($1, $2)`, f.g1, f.web)
	got := f.json(admin, "/api/v1/reports/misconfigurations?q=web")
	found := false
	for _, it := range got.Items {
		found = found || it["kind"] == "ha_redundancy"
	}
	if !found {
		t.Errorf("one-node HA group not reported: %v", got.Items)
	}
	_ = model.Group{}
}

func TestSSHCAMisconfigurations(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pool := f.pg.Pool()
	_, _ = pool.Exec(ctx, `DROP TABLE IF EXISTS ssh_ca_settings, ssh_ca_keys CASCADE`)
	_, _ = pool.Exec(ctx, `DROP TABLE IF EXISTS goose_sshca_reports_test`)
	if err := store.RunGooseMigrations(ctx, pool, sshca.Migrations, "migrations", "goose_sshca_reports_test"); err != nil {
		t.Fatal(err)
	}
	kinds := func() map[string]bool {
		out := map[string]bool{}
		for _, it := range f.json(admin, "/api/v1/reports/misconfigurations").Items {
			k, _ := it["kind"].(string)
			out[k] = true
		}
		return out
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO ssh_ca_keys (public_key, fingerprint, state, activated_at) VALUES ('k', 'a', 'active', now() - interval '10 days')`)
	if k := kinds(); k["ssh_ca_overdue"] || k["ssh_ca_rotation_stuck"] {
		t.Fatalf("a fresh CA was reported: %v", k)
	}
	exec(`UPDATE ssh_ca_keys SET activated_at = now() - interval '120 days'`)
	exec(`INSERT INTO ssh_ca_keys (public_key, fingerprint, state, activate_at) VALUES ('k2', 'b', 'pending', now() - interval '2 days')`)
	if k := kinds(); !k["ssh_ca_overdue"] || !k["ssh_ca_rotation_stuck"] {
		t.Fatalf("an overdue CA with a stuck rotation was not reported: %v", k)
	}
}
