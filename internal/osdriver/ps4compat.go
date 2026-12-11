package osdriver

import (
	"regexp"
	"strings"
)

// winForbidden lists PowerShell syntax and commands that do not exist in
// Windows PowerShell 4.0 (Server 2012 R2 without WMF 5.1). Our scripts must
// run there, and nobody runs CI on 2012 R2, so the tests that call
// PowerShell4Problems on every embedded script are the guard.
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

// PowerShell4Problems returns a message for each forbidden construct in a
// script. Comments are stripped first so they may explain what to avoid.
func PowerShell4Problems(src string) []string {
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
