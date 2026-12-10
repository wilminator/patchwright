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

// winBuildScript assembles a runnable script: an identifying comment, the
// parameters, common.ps1, then the named script.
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
	body, err := winScriptSource(name)
	if err != nil {
		return "", err
	}
	common, err := winScriptSource("common")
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
	sb.WriteString(common)
	sb.WriteString("\n")
	sb.WriteString(body)
	return sb.String(), nil
}

// winWorkerScript is the file uploaded for the scheduled task: common.ps1
// plus the worker. It reads its parameters from params.json next to it.
func winWorkerScript() ([]byte, error) {
	common, err := winScriptSource("common")
	if err != nil {
		return nil, err
	}
	body, err := winScriptSource("install-worker")
	if err != nil {
		return nil, err
	}
	// Windows PowerShell reads a BOM-less .ps1 as the ANSI code page; our
	// scripts are pure ASCII so that is fine, and we keep CRLF line endings
	// out of the picture: PowerShell accepts LF.
	return []byte(common + "\n" + body), nil
}
