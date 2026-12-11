// Package pslint checks Patchwright's embedded PowerShell scripts for
// syntax and commands that Windows PowerShell 4.0 does not have.
//
// Why a package of its own? Several packages ship PowerShell (the Windows
// OS driver, the Hyper-V snapshot provider, ...). Nobody runs CI on
// Windows Server 2012 R2, so a regular-expression check in each package's
// tests is the guard, and keeping the list here means every package is
// held to the same rules instead of each keeping a copy that drifts.
//
// The checks are deliberately simple regular expressions: they can have
// false positives (which a test will show immediately) but are cheap and
// need no PowerShell parser.
package pslint

import (
	"regexp"
	"strconv"
	"strings"
)

// forbidden lists PowerShell syntax and commands that do not exist in
// Windows PowerShell 4.0 (Server 2012 R2 without WMF 5.1).
var forbidden = []struct {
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
	blockComment = regexp.MustCompile(`(?s)<#.*?#>`)
	lineComment  = regexp.MustCompile(`(?m)^\s*#.*$`)
	hereString   = regexp.MustCompile(`(?m)@["']\s*$`)
)

// PS4Problems returns one message per construct in src that Windows
// PowerShell 4.0 cannot run. Comments are stripped first so they may
// explain what to avoid.
func PS4Problems(src string) []string {
	code := blockComment.ReplaceAllString(src, "")
	code = lineComment.ReplaceAllString(code, "")
	var out []string
	for _, f := range forbidden {
		if m := f.re.FindString(code); m != "" {
			out = append(out, f.why+": "+strings.TrimSpace(m))
		}
	}
	return out
}

// ScriptProblems is PS4Problems plus the two rules for scripts that are
// compacted and sent as -EncodedCommand:
//
//   - no here-strings: compaction trims every line, which would change a
//     here-string's contents;
//   - ASCII only: Windows PowerShell reads a .ps1 without a byte order
//     mark in the ANSI code page, so non-ASCII text would be mangled when
//     a script is uploaded as a file.
func ScriptProblems(src string) []string {
	out := PS4Problems(src)
	if m := hereString.FindString(src); m != "" {
		out = append(out, "here-strings are not allowed (compaction would change them)")
	}
	for i, r := range src {
		if r > 127 {
			out = append(out, "non-ASCII character "+string(r)+" at byte "+strconv.Itoa(i))
			break
		}
	}
	return out
}
