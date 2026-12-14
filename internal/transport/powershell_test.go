package transport

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

func decodeUTF16LE(t *testing.T, b64 string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	if len(b)%2 != 0 {
		t.Fatalf("odd byte count %d", len(b))
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

func TestEncodePowerShell(t *testing.T) {
	// Known value: "dir" in UTF-16LE is 64 00 69 00 72 00.
	if got, want := EncodePowerShell("dir"), "ZABpAHIA"; got != want {
		t.Fatalf("EncodePowerShell(dir) = %q, want %q", got, want)
	}
	// Round trip with quotes, newlines and non-BMP characters (surrogates).
	script := "Write-Output \"it's 100% ok\"\r\n& { 'ü€😀' }"
	if got := decodeUTF16LE(t, EncodePowerShell(script)); got != script {
		t.Fatalf("round trip = %q, want %q", got, script)
	}
}

func TestPowerShellCommandLine(t *testing.T) {
	cl := PowerShellCommandLine("exit 3")
	prefix := "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
	if !strings.HasPrefix(cl, prefix) {
		t.Fatalf("unexpected command line %q", cl)
	}
	if got := decodeUTF16LE(t, strings.TrimPrefix(cl, prefix)); got != "exit 3" {
		t.Fatalf("decoded %q", got)
	}
	if !FitsCommandLine(cl) {
		t.Fatal("short script should fit")
	}
	if FitsCommandLine(PowerShellCommandLine(strings.Repeat("x", 4000))) {
		t.Fatal("4000-char script should not fit after encoding")
	}
}

func TestPowerShellFileHelpers(t *testing.T) {
	if got := PowerShellFileCommandLine(`C:\Temp\a b.ps1`); !strings.HasSuffix(got, `-File "C:\Temp\a b.ps1"`) {
		t.Fatalf("got %q", got)
	}
	b := PowerShellFileBytes("ü")
	if !bytes.Equal(b, []byte{0xEF, 0xBB, 0xBF, 0xC3, 0xBC}) {
		t.Fatalf("got % x", b)
	}
	if !strings.HasPrefix(PreparePowerShell("x"), "$ProgressPreference") {
		t.Fatal("prelude missing")
	}
}

func TestQuotePowerShell(t *testing.T) {
	for in, want := range map[string]string{
		"":             "''",
		"a b $x `n":    "'a b $x `n'",
		"it's":         "'it''s'",
		"\u2018\u2019": "'\u2018\u2018\u2019\u2019'",
		"\u201a\u201b": "'\u201a\u201a\u201b\u201b'",
		`say "hi"`:     `'say "hi"'`,
	} {
		if got := QuotePowerShell(in); got != want {
			t.Errorf("QuotePowerShell(%q) = %q, want %q", in, got, want)
		}
	}
}
