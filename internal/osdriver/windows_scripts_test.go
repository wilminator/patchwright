package osdriver

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// winForbidden lists PowerShell syntax and commands that do not exist in
// Windows PowerShell 4.0 (Server 2012 R2 without WMF 5.1). Our scripts must
// run there, and nobody runs CI on 2012 R2, so this test is the guard.
var winForbidden = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(?im)^\s*class\s+\w+`), "classes are PowerShell 5+"},
	{regexp.MustCompile(`(?im)^\s*enum\s+\w+`), "enums are PowerShell 5+"},
	{regexp.MustCompile(`(?i)\busing\s+(namespace|module)\b`), "using statements are PowerShell 5+"},
	{regexp.MustCompile(`::new\(`), "::new() is PowerShell 5+; use New-Object"},
	{regexp.MustCompile(`\?\?`), "?? and ??= are PowerShell 7+"},
	{regexp.MustCompile(`\?\.|\?\[`), "null-conditional ?. and ?[] are PowerShell 7+"},
	{regexp.MustCompile(`\s\?\s[^:\n]*\s:\s`), "the ternary operator is PowerShell 7+"},
	{regexp.MustCompile(`&&|\|\|`), "pipeline chain operators are PowerShell 7+"},
	{regexp.MustCompile(`(?i)-AsHashtable`), "-AsHashtable is PowerShell 6+"},
	{regexp.MustCompile(`(?i)ConvertFrom-Json[^\n]*-Depth`), "ConvertFrom-Json -Depth is PowerShell 6+"},
	{regexp.MustCompile(`(?i)Get-ComputerInfo`), "Get-ComputerInfo is PowerShell 5.1+"},
	{regexp.MustCompile(`(?i)New-TemporaryFile`), "New-TemporaryFile is PowerShell 5+"},
	{regexp.MustCompile(`(?i)(Compress|Expand)-Archive`), "archive cmdlets are PowerShell 5+"},
	{regexp.MustCompile(`(?i)-NoNewline`), "-NoNewline is PowerShell 5+"},
	{regexp.MustCompile(`(?i)utf8(No)?BOM`), "utf8NoBOM/utf8BOM encodings are PowerShell 6+"},
	{regexp.MustCompile(`(?i)-AdditionalChildPath`), "Join-Path -AdditionalChildPath is PowerShell 6+"},
	{regexp.MustCompile(`(?i)ForEach-Object\s[^\n]*-Parallel`), "ForEach-Object -Parallel is PowerShell 7+"},
	{regexp.MustCompile(`(?i)\$PSStyle`), "$PSStyle is PowerShell 7.2+"},
	{regexp.MustCompile(`(?i)#requires\s+-version\s+[5-9]`), "scripts must not require PowerShell 5+"},
}

var (
	winBlockComment = regexp.MustCompile(`(?s)<#.*?#>`)
	winLineComment  = regexp.MustCompile(`(?m)^\s*#.*$`)
)

// winFindForbidden returns a message for each forbidden construct in a
// script. Comments are stripped first so they may explain what to avoid.
func winFindForbidden(src string) []string {
	code := winBlockComment.ReplaceAllString(src, "")
	code = winLineComment.ReplaceAllString(code, "")
	var out []string
	for _, f := range winForbidden {
		if m := f.re.FindString(code); m != "" {
			out = append(out, f.why+": "+strings.TrimSpace(m))
		}
	}
	return out
}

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
