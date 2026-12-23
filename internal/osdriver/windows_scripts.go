package osdriver

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// The PowerShell scripts live in winscripts/ as real .ps1 files rather than
// Go string constants, so they get editor syntax highlighting and can be run
// by hand on a Windows box while debugging. go:embed compiles them into the
// binary, so nothing has to be shipped alongside it.
//
//go:embed winscripts/*.ps1
var winScriptFS embed.FS

// Marker lines around the one JSON document each script prints. Anything
// else on stdout (PowerShell banners, warnings from a profile, CLIXML
// fragments) is ignored.
const (
	winBeginMarker = "===PW-BEGIN==="
	winEndMarker   = "===PW-END==="
)

// winScriptSource returns one embedded script's text.
func winScriptSource(name string) (string, error) {
	b, err := winScriptFS.ReadFile("winscripts/" + name + ".ps1")
	if err != nil {
		return "", fmt.Errorf("windows: unknown script %q: %w", name, err)
	}
	return string(b), nil
}

// winIncludes lists the helper files each script needs besides common.ps1.
// Helpers are only included where used, to keep the command line short.
var winIncludes = map[string][]string{
	"updates":            {"wuhelpers"},
	"updates-offline":    {"wuhelpers"},
	"install-worker":     {"workercommon", "wuhelpers", "muregister"},
	"mu-register-worker": {"workercommon", "wuhelpers", "muregister"},
	"lock-worker":        {"workercommon", "wuhelpers"},
}

// winAssemble concatenates common.ps1, the script's helpers and the script.
func winAssemble(name string) (string, error) {
	var sb strings.Builder
	for _, part := range append(append([]string{"common"}, winIncludes[name]...), name) {
		src, err := winScriptSource(part)
		if err != nil {
			return "", err
		}
		sb.WriteString(src)
		sb.WriteString("\n")
	}
	return sb.String(), nil
}

// winBuildScript assembles a runnable script: an identifying comment, the
// parameters, then common.ps1, helpers and the named script, compacted.
//
// Parameters travel as base64-encoded JSON rather than being spliced into
// PowerShell string literals. That makes quoting a non-issue: no value (a
// package title with quotes, a path with $ signs, Unicode "smart quotes" that
// PowerShell also treats as quote characters) can break out of a literal.
// The script sees them as $PW, e.g. $PW.dir.
//
// The "# pw-script: <name>" first line names the script in logs and lets
// tests route fake responses by substring.
func winBuildScript(name string, params any) (string, error) {
	src, err := winAssemble(name)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# pw-script: %s\n", name)
	if params != nil {
		js, err := json.Marshal(params)
		if err != nil {
			return "", fmt.Errorf("windows %s: encode params: %w", name, err)
		}
		fmt.Fprintf(&sb, "$PW = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s')))\n",
			base64.StdEncoding.EncodeToString(js))
	}
	sb.WriteString(winCompact(src))
	return sb.String(), nil
}

// winWorkerScript is the file uploaded for a scheduled task
// (install-worker or mu-register-worker). It is not
// compacted (it is a file, not a command line), so the comments are there
// for anyone reading it on the server. It reads its parameters from
// params.json next to it. The scripts are pure ASCII (a test checks), which
// matters because Windows PowerShell reads a BOM-less .ps1 as ANSI.
func winWorkerScript(name string) ([]byte, error) {
	src, err := winAssemble(name)
	if err != nil {
		return nil, err
	}
	return []byte(src), nil
}

// winCompact drops comment lines, blank lines and indentation before a
// script is sent. Scripts travel as -EncodedCommand (UTF-16, then base64:
// about 2.7x the size), and over SSH the command goes through cmd.exe,
// which caps a command line at 8191 characters. The comments stay in the
// .ps1 files for humans. This is safe because our scripts use no
// here-strings or multi-line string literals (a test checks
// for here-strings).
func winCompact(src string) string {
	var sb strings.Builder
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		sb.WriteString(line)
		sb.WriteString("\n")
	}
	return sb.String()
}
