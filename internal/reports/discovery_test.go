package reports

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/discovery"
)

// resetDiscovery recreates the discovery tables (Down with IF EXISTS, then Up).
func resetDiscovery(t *testing.T, f *fixture) {
	t.Helper()
	ctx := context.Background()
	files, _ := fs.Glob(discovery.Migrations, "migrations/*.sql")
	for i := len(files) - 1; i >= 0; i-- {
		b, _ := fs.ReadFile(discovery.Migrations, files[i])
		_, down, _ := strings.Cut(string(b), "-- +goose Down")
		for _, stmt := range strings.Split(down, ";") {
			_, _ = f.pg.Pool().Exec(ctx, strings.Replace(stmt, "DROP TABLE", "DROP TABLE IF EXISTS", 1))
		}
	}
	for _, name := range files {
		b, _ := fs.ReadFile(discovery.Migrations, name)
		up, _, _ := strings.Cut(string(b), "-- +goose Down")
		if _, err := f.pg.Pool().Exec(ctx, up); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestDiscoveryReports(t *testing.T) {
	f := newFixture(t)
	resetDiscovery(t, f)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pg.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO discovery_definitions (id, key, name, os_family, category, patterns)
		VALUES (1, 'java', 'Java (JRE/JDK)', 'any', 'Runtime', '{java}')`)
	exec(`INSERT INTO discovery_findings (server_id, definition_id, path, version, managed_by, managed_name) VALUES
		($1, 1, '/opt/jdk-17/bin/java', '17.0.9', 'none', ''),
		($1, 1, '/usr/lib/jvm/java-17/bin/java', '17.0.9', 'dpkg', 'openjdk-17-jre'),
		($2, 1, '/opt/jdk8/bin/java', '1.8.0_292', 'none', '')`, f.web, f.db)

	all := f.json(admin, "/api/v1/reports/discovery")
	if len(all.Items) != 3 {
		t.Fatalf("want 3 findings, got %d", len(all.Items))
	}
	un := f.json(admin, "/api/v1/reports/discovery?managed=none")
	if len(un.Items) != 2 {
		t.Errorf("managed=none: %v", names(un.Items, "path"))
	}
	if m := f.json(admin, "/api/v1/reports/discovery?managed=managed"); len(m.Items) != 1 || names(m.Items, "managed_name")[0] != "openjdk-17-jre" {
		t.Errorf("managed=managed: %v", names(m.Items, "path"))
	}
	if q := f.json(admin, "/api/v1/reports/discovery?q=1.8.0"); len(q.Items) != 1 {
		t.Errorf("version search: %v", names(q.Items, "path"))
	}
	// A viewer scoped to the "web" group sees only web1's files.
	scoped := f.json(f.webViewer(), "/api/v1/reports/discovery")
	if len(scoped.Items) != 2 {
		t.Errorf("scoped viewer saw %v", names(scoped.Items, "path"))
	}
	sum := f.json(admin, "/api/v1/reports/discovery/summary")
	if len(sum.Items) != 2 { // 17.0.9 and 1.8.0_292
		t.Fatalf("summary: %v", sum.Items)
	}
	rows := f.csv(admin, "/api/v1/reports/discovery?managed=none&format=csv")
	if len(rows) != 3 || rows[0][5] != "path" {
		t.Errorf("csv: %v", rows)
	}
}
