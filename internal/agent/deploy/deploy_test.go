package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxScriptSyntaxAndQuoting(t *testing.T) {
	s := Script(Params{
		OS: "linux", BaseURL: "https://pw.example/", Server: "gw:8443",
		Token: "tok'en; rm -rf /", CAFingerprint: "SHA256:ab",
		SHA256: map[string]string{"linux/amd64": "deadbeef"},
	})
	for _, want := range []string{
		"URL='https://pw.example/agent/v1/download/linux/'\"$ARCH\"",
		`PATCHWRIGHT_ENROLL_TOKEN='tok'\''en; rm -rf /'`,
		"amd64) EXPECTED='deadbeef'",
		"--ca-fingerprint 'SHA256:ab'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q:\n%s", want, s)
		}
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		f := filepath.Join(t.TempDir(), "s.sh")
		_ = os.WriteFile(f, []byte(s), 0o600)
		if out, err := exec.Command(sh, "-n", f).CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}

func TestWindowsScript(t *testing.T) {
	s := InstallScript("windows", "https://pw.example", "gw:8443", "it's", "SHA256:ab")
	for _, want := range []string{
		"$url = 'https://pw.example/agent/v1/download/windows/amd64'",
		"$env:PATCHWRIGHT_ENROLL_TOKEN = 'it''s'",
		"& $exe install --force --server 'gw:8443' --ca-fingerprint 'SHA256:ab'",
		"Get-FileHash",
		"if ($build -lt 14393) { Write-Output (\"patchwright: warning:",
		"}\n# A download folder that cannot be removed yet (seen on Server 2012 R2) is\n# no reason to fail: every real failure above has already thrown.\nexit 0\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "klist") {
		t.Error("tickets purged without a gMSA")
	}
	g := Script(Params{OS: "windows", Server: "s", CAFingerprint: "f", GMSA: `CORP\pw$`})
	if i, j := strings.Index(g, "klist.exe') -li 0x3e7 purge"), strings.Index(g, "& $exe install"); i < 0 || i > j {
		t.Errorf("gMSA install must purge the computer's tickets first:\n%s", g)
	}
}

func TestWindowsScriptTokenFile(t *testing.T) {
	s := Script(Params{OS: "windows", Server: "s", CAFingerprint: "f", Token: "pwe_secret", TokenFile: `C:/Windows/Temp/it's.token`})
	if strings.Contains(s, "pwe_secret") {
		t.Fatalf("token in the script:\n%s", s)
	}
	read := strings.Index(s, "$env:PATCHWRIGHT_ENROLL_TOKEN = [IO.File]::ReadAllText('C:/Windows/Temp/it''s.token').Trim()\n")
	del := strings.Index(s, "Remove-Item -Force -LiteralPath 'C:/Windows/Temp/it''s.token'\n")
	download := strings.Index(s, "Invoke-WebRequest -UseBasicParsing")
	if read < 0 || del < read || download < del {
		t.Fatalf("the token file must be read, then deleted, before the download:\n%s", s)
	}
}

func TestUnknownOSFails(t *testing.T) {
	if s := InstallScript("plan9", "u", "s", "t", "f"); !strings.Contains(s, "exit 1") {
		t.Fatal(s)
	}
}

func TestInstallFlags(t *testing.T) {
	// Defaults: no flags, so the agent's own defaults (dedicated account)
	// apply exactly as for a hand-run install.
	if s := Script(Params{OS: "linux", Server: "s", CAFingerprint: "f"}); strings.Contains(s, "--run-as") {
		t.Fatalf("unexpected flags:\n%s", s)
	}
	l := Script(Params{OS: "linux", Server: "s", CAFingerprint: "f", RunAs: "service", SudoMode: "restricted"})
	if !strings.Contains(l, "--ca-fingerprint 'f' --run-as 'service' --sudo-mode 'restricted'\n") {
		t.Errorf("linux flags:\n%s", l)
	}
	w := Script(Params{OS: "windows", Server: "s", CAFingerprint: "f", GMSA: `CORP\pw$`})
	if !strings.Contains(w, `--ca-fingerprint 'f' --gmsa 'CORP\pw$'`) {
		t.Errorf("windows flags:\n%s", w)
	}
}

func TestScriptFallbackServersAndProxy(t *testing.T) {
	p := Params{OS: "linux", BaseURL: "https://pw", Servers: []string{"a:1", "srv:corp.example.com"}, Token: "t", CAFingerprint: "SHA256:x", Proxy: "env"}
	if s := Script(p); !strings.Contains(s, "--server 'a:1' --server 'srv:corp.example.com' --ca-fingerprint") || !strings.Contains(s, "--proxy 'env'") {
		t.Fatalf("linux:\n%s", s)
	}
	p.OS = "windows"
	if s := Script(p); !strings.Contains(s, "--server 'a:1' --server 'srv:corp.example.com'") || !strings.Contains(s, "--proxy 'env'") {
		t.Fatalf("windows:\n%s", s)
	}
}

func TestScriptPinsSelfSignedWebCertificate(t *testing.T) {
	pin := TLSPin{SPKI: "sha256//AAAA", CertSHA256: "abcd"}
	lin := Script(Params{OS: "linux", BaseURL: "https://pw.example.com:8444", Servers: []string{"pw:8443"}, Token: "t", CAFingerprint: "SHA256:x", Pin: pin})
	if !strings.Contains(lin, "--pinnedpubkey 'sha256//AAAA'") || strings.Contains(lin, "wget") {
		t.Errorf("linux script not pinned:\n%s", lin)
	}
	win := Script(Params{OS: "windows", BaseURL: "https://pw.example.com:8444", Servers: []string{"pw:8443"}, Token: "t", CAFingerprint: "SHA256:x", Pin: pin})
	if !strings.Contains(win, "[PwPin]::Pin = 'abcd'") {
		t.Errorf("windows script not pinned:\n%s", win)
	}
	if plain := Script(Params{OS: "linux", BaseURL: "https://pw", Servers: []string{"pw:8443"}}); strings.Contains(plain, "pinnedpubkey") {
		t.Error("pin added without a pin")
	}
}

// The pasted Windows command is one line; the C# inside it must still compile,
// so the source may only be joined with spaces.
func TestWindowsPinOneLiner(t *testing.T) {
	one := TLSPin{SPKI: "sha256//AAAA", CertSHA256: "abcd"}.WindowsPinOneLiner()
	src := strings.Join(strings.Fields(pwPinType), " ")
	if strings.Contains(one, "\n") || !strings.Contains(one, "Add-Type -TypeDefinition "+psQuote(src)+"; ") {
		t.Errorf("C# source changed:\n%s", one)
	}
	if !strings.HasSuffix(one, "[PwPin]::Pin = 'abcd'; [Net.ServicePointManager]::ServerCertificateValidationCallback = [PwPin]::Callback") {
		t.Errorf("one-liner:\n%s", one)
	}
	if (TLSPin{}).WindowsPinOneLiner() != "" {
		t.Error("one-liner without a pin")
	}
}
