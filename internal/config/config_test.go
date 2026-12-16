package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestGatewayAddressesAndCertSettings(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(empty, nil, 0o600)
	c, err := LoadFrom(envMap(map[string]string{
		"PATCHWRIGHT_CONFIG":                      empty,
		"PATCHWRIGHT_GATEWAY_PUBLIC_ADDR":         " pw.example.com:8443, 10.0.0.5:8443 ,srv:corp.example.com",
		"PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY": "30d",
		"PATCHWRIGHT_GATEWAY_EXPIRED_CERT_GRACE":  "off",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Gateway.PublicAddrs(); len(got) != 3 || got[0] != "pw.example.com:8443" || got[1] != "10.0.0.5:8443" || got[2] != "srv:corp.example.com" {
		t.Fatalf("addrs %q", got)
	}
	if c.Gateway.AgentCertValidity != 30*24*time.Hour || c.Gateway.ExpiredCertGrace >= 0 {
		t.Fatalf("validity %v grace %v", c.Gateway.AgentCertValidity, c.Gateway.ExpiredCertGrace)
	}
	if _, err := LoadFrom(envMap(map[string]string{"PATCHWRIGHT_CONFIG": empty, "PATCHWRIGHT_GATEWAY_AGENT_CERT_VALIDITY": "soon"})); err == nil {
		t.Fatal("bad validity accepted")
	}
}

func TestGatewayAddrWarnings(t *testing.T) {
	isLocal := func(a string) bool { return strings.HasPrefix(a, "localhost") }
	c := &Config{}
	if w := c.GatewayAddrWarnings(isLocal); len(w) != 1 || !strings.Contains(w[0], "not set") {
		t.Fatalf("unset: %v", w)
	}
	c.Gateway.PublicAddr = "localhost:8443,pw:8443"
	if w := c.GatewayAddrWarnings(isLocal); len(w) != 1 || !strings.Contains(w[0], "localhost:8443") {
		t.Fatalf("loopback: %v", w)
	}
	c.Gateway.PublicAddr = "pw:8443"
	if w := c.GatewayAddrWarnings(isLocal); len(w) != 0 {
		t.Fatalf("good: %v", w)
	}
}

func TestKMSSettings(t *testing.T) {
	dir := t.TempDir()
	sid := filepath.Join(dir, "sid")
	os.WriteFile(sid, []byte("secret-id\n"), 0o600)
	cfgPath := filepath.Join(dir, "c.yaml")
	os.WriteFile(cfgPath, []byte("kms:\n  provider: transit\n  transit:\n    address: https://vault:8200\n    key: pw\n"), 0o600)
	c, err := LoadFrom(envMap(map[string]string{
		"PATCHWRIGHT_CONFIG":                     cfgPath,
		"PATCHWRIGHT_KMS_TRANSIT_ROLE_ID":        "role",
		"PATCHWRIGHT_KMS_TRANSIT_SECRET_ID_FILE": sid,
	}))
	if err != nil {
		t.Fatal(err)
	}
	tr := c.KMS.Transit
	if !c.KMS.Enabled() || tr.Address != "https://vault:8200" || tr.Key != "pw" || tr.RoleID != "role" || tr.SecretID != "secret-id" {
		t.Fatalf("%+v", c.KMS)
	}
	// A KMS replaces the master key requirement.
	if err := c.RequireMasterKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(envMap(map[string]string{"PATCHWRIGHT_CONFIG": "", "PATCHWRIGHT_KMS": "gcp"})); err == nil {
		t.Fatal("unknown KMS accepted")
	}
}

func TestValidateTLSHTTPSOnly(t *testing.T) {
	if err := (&Config{PublicURL: "http://pw.example.com"}).validateTLS(); err == nil {
		t.Error("http:// public URL accepted")
	}
	if err := (&Config{PublicURL: "https://pw.example.com", TLSCertFile: "c"}).validateTLS(); err == nil {
		t.Error("certificate without key accepted")
	}
	if err := (&Config{PublicURL: "https://pw.example.com"}).validateTLS(); err != nil {
		t.Error(err)
	}
}

func TestPublicURLHostIsLowerCased(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(empty, nil, 0o600)
	c, err := LoadFrom(envMap(map[string]string{
		"PATCHWRIGHT_CONFIG":     empty,
		"PATCHWRIGHT_PUBLIC_URL": "HTTPS://PATCHWRIGHT.Avc.edu:8444/",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://patchwright.avc.edu:8444" {
		t.Fatalf("public URL %q", c.PublicURL)
	}
	if got := lowerURLAuthority("https://Host.example/Path/X"); got != "https://host.example/Path/X" {
		t.Fatalf("path changed: %q", got)
	}
}
