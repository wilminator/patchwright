package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/vault"
)

func envMap(m map[string]string) Env {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoadYAMLEnvAndFiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfgPath, []byte("listen: \":9000\"\npublic_url: https://pw.example.com/\nworkers: 3\noidc:\n  issuer: https://idp\n"), 0o600)
	key, _ := vault.GenerateMasterKey()
	keyFile := filepath.Join(dir, "mk")
	os.WriteFile(keyFile, []byte(key+"\n"), 0o600)
	pwFile := filepath.Join(dir, "pw")
	os.WriteFile(pwFile, []byte("s3cret\n"), 0o600)

	c, err := LoadFrom(envMap(map[string]string{
		"PATCHWRIGHT_CONFIG":                 cfgPath,
		"PATCHWRIGHT_WORKERS":                "7", // env beats YAML
		"PATCHWRIGHT_MASTER_KEY_FILE":        keyFile,
		"PATCHWRIGHT_DATABASE_PASSWORD_FILE": pwFile,
		"PATCHWRIGHT_DATABASE_HOST":          "db",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9000" || c.Workers != 7 || c.OIDC.Issuer != "https://idp" || c.PublicURL != "https://pw.example.com" {
		t.Fatalf("%+v", c)
	}
	if len(c.MasterKey) != 32 || !c.CookieSecure() || c.Gateway.PublicAddr != "pw.example.com:8443" {
		t.Fatalf("key %d secure %v gw %q", len(c.MasterKey), c.CookieSecure(), c.Gateway.PublicAddr)
	}
	dsn, err := c.DSN()
	if err != nil || dsn != "postgres://patchwright:s3cret@db:5432/patchwright?sslmode=disable" {
		t.Fatalf("%q %v", dsn, err)
	}
	if len(c.Warnings) == 0 || !strings.Contains(c.Warnings[0], "COOKIE_KEY") {
		t.Fatalf("want cookie warning, got %v", c.Warnings)
	}
}

func TestMissingExplicitConfigFails(t *testing.T) {
	if _, err := LoadFrom(envMap(map[string]string{"PATCHWRIGHT_CONFIG": "/nonexistent/x.yaml"})); err == nil {
		t.Fatal("want error")
	}
}

func TestBadCookieKey(t *testing.T) {
	if _, err := LoadFrom(envMap(map[string]string{"PATCHWRIGHT_CONFIG": "", "PATCHWRIGHT_COOKIE_KEY": "abc"})); err == nil {
		t.Fatal("want error")
	}
}
