package transport

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
)

// MaxCommandLine is the longest command line cmd.exe accepts (8191
// characters). Both Windows transports end up handing our command to
// cmd.exe: OpenSSH for Windows uses cmd.exe as its default shell, and a
// WinRM "shell" is a cmd.exe process. A longer line is silently truncated
// or rejected, so the SSH and WinRM clients check this limit and fall back
// to uploading the script as a file when it would be exceeded.
const MaxCommandLine = 8191

// powerShellPrefix is the fixed part of every PowerShell command line.
//
//   - -NoProfile: a user's profile script could print text, change
//     preferences or simply be slow; we want the same clean environment on
//     every server.
//   - -NonInteractive: if a script ever prompts (Read-Host, a confirmation),
//     fail immediately instead of hanging the job forever.
//   - -ExecutionPolicy Bypass: applies to this process only and lets -File
//     run our uploaded scripts even where the machine policy is
//     RemoteSigned/AllSigned. It does not change the machine policy.
const powerShellPrefix = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass"

// powerShellPrelude is prepended to every script by PreparePowerShell.
//
// PowerShell writes progress bars (Invoke-WebRequest, Expand-Archive, ...)
// to a "progress stream". When stdout is not a console, as over SSH or
// WinRM, those records are serialized as "#< CLIXML" XML blobs on stderr,
// which pollute job logs and can make stderr look like an error. Turning
// progress off removes them and also makes downloads noticeably faster.
const powerShellPrelude = "$ProgressPreference = 'SilentlyContinue'\n"

// EncodePowerShell returns script in the form PowerShell's -EncodedCommand
// expects: the UTF-16LE bytes of the script, base64 encoded.
//
// Why bother? Between Go and PowerShell a command passes through SSH, then
// cmd.exe, then PowerShell's own argument parser, and each layer has its
// own quoting rules. Base64 contains only [A-Za-z0-9+/=], which none of
// those layers treat specially, so the script arrives byte for byte.
// UTF-16LE is required because that is how Windows represents strings
// internally and what -EncodedCommand decodes.
func EncodePowerShell(script string) string {
	units := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(units))
	for i, u := range units {
		b[2*i] = byte(u)
		b[2*i+1] = byte(u >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// PowerShellCommandLine returns a complete command line that runs script in
// Windows PowerShell via -EncodedCommand. The result may exceed
// MaxCommandLine for long scripts (it is roughly 2.7 times the script
// length); use FitsCommandLine to check first.
func PowerShellCommandLine(script string) string {
	return powerShellPrefix + " -EncodedCommand " + EncodePowerShell(script)
}

// PowerShellFileCommandLine returns a command line that runs the script
// file at path with -File. This is the fallback for scripts too long for
// -EncodedCommand. path must not contain double quotes (Windows paths
// cannot).
func PowerShellFileCommandLine(path string) string {
	return powerShellPrefix + ` -File "` + path + `"`
}

// FitsCommandLine reports whether a command line is short enough for
// cmd.exe.
func FitsCommandLine(cmdline string) bool {
	return len(cmdline) <= MaxCommandLine
}

// PreparePowerShell returns script with Patchwright's standard prelude
// (progress output disabled) prepended. Transports call it once, before
// either encoding the script or uploading it as a .ps1 file, so both paths
// behave the same.
func PreparePowerShell(script string) string {
	return powerShellPrelude + script
}

// PowerShellFileBytes returns script encoded for writing to a .ps1 file:
// UTF-8 with a byte order mark. Windows PowerShell 5.1 reads BOM-less files
// in the legacy ANSI code page, which would corrupt any non-ASCII
// characters (for example in package titles or paths); the BOM makes it
// read UTF-8.
func PowerShellFileBytes(script string) []byte {
	return append([]byte{0xEF, 0xBB, 0xBF}, script...)
}

// psQuotes doubles every character that PowerShell reads as a single quote:
// the ASCII one and the typographic ones U+2018, U+2019, U+201A and U+201B.
// Any of them ends a single-quoted string unless another one follows.
var psQuotes = strings.NewReplacer("'", "''", "\u2018", "\u2018\u2018", "\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a", "\u201b", "\u201b\u201b")

// QuotePowerShell returns s as a PowerShell single-quoted string literal.
// Nothing inside it is expanded, so s arrives exactly and never runs as code.
// Use it for every value written into a PowerShell script.
func QuotePowerShell(s string) string { return "'" + psQuotes.Replace(s) + "'" }
