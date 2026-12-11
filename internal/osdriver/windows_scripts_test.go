package osdriver

import (
	"io/fs"
	"regexp"
	"testing"
)

// winFindForbidden is PowerShell4Problems (ps4compat.go), which other
// packages with embedded scripts (internal/snapshot/ossnap) reuse.
func winFindForbidden(src string) []string { return PowerShell4Problems(src) }

func TestWindowsScriptsArePowerShell4Compatible(t *testing.T) {
	files, err := fs.Glob(winScriptFS, "winscripts/*.ps1")
	if err != nil || len(files) < 10 {
		t.Fatalf("embedded scripts: %v %v", files, err)
	}
	for _, f := range files {
		b, err := winScriptFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range winFindForbidden(string(b)) {
			t.Errorf("%s: %s", f, problem)
		}
		// winCompact trims every line, which would corrupt a here-string.
		if m := regexp.MustCompile(`(?m)@["']\s*$`).FindString(string(b)); m != "" {
			t.Errorf("%s: here-strings are not allowed (winCompact would change them)", f)
		}
		// Windows PowerShell reads a .ps1 without a BOM in the ANSI code
		// page, so non-ASCII characters would be mangled in the worker.
		for i, r := range string(b) {
			if r > 127 {
				t.Errorf("%s: non-ASCII character %q at byte %d", f, r, i)
				break
			}
		}
	}
}

// The scanner itself must catch what it claims to; otherwise the test above
// would pass vacuously.
func TestWinFindForbiddenCatchesPS5Syntax(t *testing.T) {
	bad := []string{
		"class Foo { }",
		"$x = [System.Text.StringBuilder]::new()",
		"$a = $b ?? 'x'",
		"$n = $obj?.Name",
		"$v = $ok ? 'yes' : 'no'",
		"git pull && echo ok",
		"$h = $s | ConvertFrom-Json -AsHashtable",
		"Get-ComputerInfo",
	}
	for _, s := range bad {
		if len(winFindForbidden(s)) == 0 {
			t.Errorf("not caught: %s", s)
		}
	}
	ok := "# a comment may mention ::new() and ?? freely\n$x = New-Object System.Text.StringBuilder\nif ($a -and $b) { 'yes' } else { 'no' }"
	if p := winFindForbidden(ok); len(p) != 0 {
		t.Errorf("false positive: %v", p)
	}
}

// -EncodedCommand doubles the script (UTF-16) and base64 grows it by 4/3.
// Over SSH the command line goes through cmd.exe, capped at 8191 characters,
// so every built script must stay under that (with room for the
// "powershell -NoProfile -EncodedCommand" prefix).
func TestWindowsScriptsFitOnCommandLine(t *testing.T) {
	for _, name := range []string{"detect", "inventory", "updates", "pendingreboot", "restart",
		"install-prepare", "install-start", "install-poll", "install-cleanup"} {
		s, err := winBuildScript(name, map[string]any{"dir": `C:\ProgramData\Patchwright\install-0123456789abcdef`, "offset": 123456})
		if err != nil {
			t.Fatal(err)
		}
		encoded := (len(s)*2 + 2) / 3 * 4
		t.Logf("%s: %d bytes, %d encoded", name, len(s), encoded)
		if encoded > 8000 {
			t.Errorf("%s: encoded command is %d characters", name, encoded)
		}
	}
}
