package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// Detection kinds (model.AppDefinition.DetectKind).
const (
	DetectRegistry = "registry_display_name" // Windows: regex over Uninstall DisplayName
	DetectPackage  = "package_name"          // Linux: dpkg-query / rpm -q
	DetectFile     = "file_version"          // file ProductVersion (Windows) or `<path> --version` (Linux)
	DetectCommand  = "command"               // custom script + VersionRegex
)

// Output markers. Remote shells print things we did not ask for: login
// banners, MOTD, PowerShell progress records, sudo lectures. Every
// detection script prints its real answer between these two lines, and the
// parser ignores everything outside them.
const (
	markerBegin = "===PW-BEGIN==="
	markerEnd   = "===PW-END==="
)

// defaultVersionRe finds the first dotted number ("v20.11.1" -> "20.11.1")
// when a definition does not supply its own VersionRegex.
var defaultVersionRe = regexp.MustCompile(`\d+(?:\.\d+)+`)

// between returns the text between the marker lines. ok is false when the
// markers are missing, which means the script did not run to completion.
func between(out string) (string, bool) {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	i := strings.Index(out, markerBegin)
	if i < 0 {
		return "", false
	}
	rest := out[i+len(markerBegin):]
	j := strings.Index(rest, markerEnd)
	if j < 0 {
		return "", false
	}
	return strings.TrimSpace(rest[:j]), true
}

// shQuote quotes s for POSIX sh: wrap it in single quotes, and replace each
// embedded single quote with: close quote, backslash-escaped quote, reopen
// quote. Nothing inside single quotes is expanded, so any path or package
// name is safe.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// psQuote quotes s as a PowerShell single-quoted string, where the only
// special character is ' itself, escaped by doubling it.
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// extractVersion pulls a version out of free-form text with re (or the
// default dotted-number regex). If re has a capture group, group 1 wins;
// that lets a definition say `OpenSSL (\S+)` and get just the number.
func extractVersion(text, re string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", nil
	}
	rx := defaultVersionRe
	if re != "" {
		var err error
		if rx, err = regexp.Compile(re); err != nil {
			return "", fmt.Errorf("version_regex: %w", err)
		}
	}
	m := rx.FindStringSubmatch(text)
	if m == nil {
		return "", nil
	}
	if len(m) > 1 && m[1] != "" {
		return strings.TrimSpace(m[1]), nil
	}
	return strings.TrimSpace(m[0]), nil
}

// ---------------------------------------------------------------------------
// registry_display_name

// RegistryEntry is one row from the Windows Uninstall registry keys.
type RegistryEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// registryScript lists every installed program's DisplayName and
// DisplayVersion from both the 64-bit and 32-bit (WOW6432Node) Uninstall
// keys. It is one round trip for all registry-based definitions; matching
// happens in Go so that admins write Go (RE2) regexes, the same flavor the
// API validates.
//
// PowerShell 4.0 compatible (Windows Server 2012 R2): no [PSCustomObject]
// ordering tricks, no -AsArray. @() around the list plus -InputObject makes
// ConvertTo-Json emit an array even when there is exactly one program.
const registryScript = `$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$items = @()
foreach ($p in $paths) {
  Get-ItemProperty -Path $p | Where-Object { $_.DisplayName } | ForEach-Object {
    $items += New-Object PSObject -Property @{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion }
  }
}
Write-Output '` + markerBegin + `'
Write-Output (ConvertTo-Json -InputObject @($items) -Compress)
Write-Output '` + markerEnd + `'
`

// ParseRegistryOutput decodes the registry script's output. It accepts an
// array, a single object (older PowerShell quirk) or nothing at all.
func ParseRegistryOutput(stdout string) ([]RegistryEntry, error) {
	body, ok := between(stdout)
	if !ok {
		return nil, errors.New("registry listing: output markers not found")
	}
	if body == "" || body == "null" {
		return nil, nil
	}
	var list []RegistryEntry
	if strings.HasPrefix(body, "{") {
		var one RegistryEntry
		if err := json.Unmarshal([]byte(body), &one); err != nil {
			return nil, fmt.Errorf("registry listing: %w", err)
		}
		return []RegistryEntry{one}, nil
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		return nil, fmt.Errorf("registry listing: %w", err)
	}
	return list, nil
}

// MatchRegistry returns the highest DisplayVersion among entries whose
// DisplayName matches pattern. "Highest" matters when, say, two builds of
// an app are side by side; we report the newest so a stale leftover does
// not flag an update that is already installed.
func MatchRegistry(entries []RegistryEntry, pattern, versionRe string) (string, error) {
	rx, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("detect_target: %w", err)
	}
	var found []string
	for _, e := range entries {
		if !rx.MatchString(e.Name) {
			continue
		}
		v := strings.TrimSpace(e.Version)
		if versionRe != "" {
			// e.g. DisplayVersion empty but version in DisplayName.
			if v, err = extractVersion(e.Version+" "+e.Name, versionRe); err != nil {
				return "", err
			}
		}
		if v != "" {
			found = append(found, v)
		}
	}
	if len(found) == 0 {
		return "", nil
	}
	sort.Slice(found, func(i, j int) bool { return CompareVersions(found[i], found[j]) > 0 })
	return found[0], nil
}

// ---------------------------------------------------------------------------
// package_name

// packageNameRe keeps package names to what dpkg and rpm allow. It is a
// second safety net on top of shell quoting.
var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:-]*$`)

// packageScript prints "dpkg <version>" or "rpm <version>" for an
// installed package, or nothing. dpkg is checked for "install ok
// installed" because dpkg-query also knows removed-but-configured packages.
func packageScript(name string) string {
	q := shQuote(name)
	return `echo '` + markerBegin + `'
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' ` + q + ` 2>/dev/null | grep -q 'install ok installed'; then
  dpkg-query -W -f='dpkg ${Version}\n' ` + q + `
elif command -v rpm >/dev/null 2>&1 && rpm -q ` + q + ` >/dev/null 2>&1; then
  rpm -q --qf 'rpm %{VERSION}\n' ` + q + ` | head -n 1
fi
echo '` + markerEnd + `'
`
}

// ParsePackageOutput returns the upstream version of a package. For dpkg it
// strips the epoch ("1:") and the Debian revision ("-1ubuntu2") because the
// vendor's "latest" never contains them; rpm's %{VERSION} already excludes
// the release.
func ParsePackageOutput(stdout, versionRe string) (string, error) {
	body, ok := between(stdout)
	if !ok {
		return "", errors.New("package query: output markers not found")
	}
	if body == "" {
		return "", nil
	}
	line := strings.SplitN(body, "\n", 2)[0]
	tool, v, _ := strings.Cut(strings.TrimSpace(line), " ")
	v = strings.TrimSpace(v)
	if versionRe != "" {
		return extractVersion(v, versionRe)
	}
	if tool == "dpkg" {
		if _, after, ok := strings.Cut(v, ":"); ok {
			v = after
		}
		if k := strings.LastIndex(v, "-"); k > 0 {
			v = v[:k]
		}
	}
	return v, nil
}

// ---------------------------------------------------------------------------
// file_version and command

// fileVersionScript builds the per-OS probe. On Windows the path may use
// %ProgramFiles%-style variables, expanded remotely so 32/64-bit and
// localized paths work.
func fileVersionScript(osFamily, path string) transport.Command {
	if osFamily == "windows" {
		return transport.Command{Shell: transport.PowerShell, Script: `$ErrorActionPreference = 'SilentlyContinue'
$p = [Environment]::ExpandEnvironmentVariables(` + psQuote(path) + `)
Write-Output '` + markerBegin + `'
if (Test-Path -LiteralPath $p) { Write-Output ((Get-Item -LiteralPath $p).VersionInfo.ProductVersion) }
Write-Output '` + markerEnd + `'
`}
	}
	q := shQuote(path)
	return transport.Command{Shell: transport.POSIX, Script: `echo '` + markerBegin + `'
if [ -x ` + q + ` ]; then ` + q + ` --version 2>&1 | head -n 5; fi
echo '` + markerEnd + `'
`}
}

// commandScript wraps an admin-written script with the markers. The
// script runs in a subshell / script block so an `exit` inside it does not
// skip the end marker.
func commandScript(osFamily, script string) transport.Command {
	if osFamily == "windows" {
		return transport.Command{Shell: transport.PowerShell, Script: `Write-Output '` + markerBegin + `'
& {
` + script + `
} 2>&1 | Out-String -Width 4096
Write-Output '` + markerEnd + `'
`}
	}
	return transport.Command{Shell: transport.POSIX, Script: `echo '` + markerBegin + `'
(
` + script + `
) 2>&1
echo '` + markerEnd + `'
`}
}

// ParseTextOutput extracts a version from file_version / command output.
// Windows ProductVersion sometimes uses "1, 2, 3, 4"; that is normalized to
// dots first.
func ParseTextOutput(stdout, versionRe string) (string, error) {
	body, ok := between(stdout)
	if !ok {
		return "", errors.New("output markers not found")
	}
	body = strings.ReplaceAll(body, ", ", ".")
	return extractVersion(body, versionRe)
}

// ---------------------------------------------------------------------------
// Detector

// Detector finds installed versions of a set of app definitions on one
// server. It caches the registry listing so N registry-based definitions
// cost one remote command, not N.
type Detector struct {
	T        transport.Transport
	OSFamily string

	registry    []RegistryEntry
	registryErr error
	registryRan bool
}

// Detect returns the installed version of app, or "" if not installed.
func (d *Detector) Detect(ctx context.Context, app model.AppDefinition) (string, error) {
	switch app.DetectKind {
	case DetectRegistry:
		if d.OSFamily != "windows" {
			return "", errors.New("registry detection only works on Windows")
		}
		if !d.registryRan {
			d.registryRan = true
			res, err := d.T.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: registryScript})
			if err == nil {
				d.registry, err = ParseRegistryOutput(string(res.Stdout))
			}
			d.registryErr = err
		}
		if d.registryErr != nil {
			return "", d.registryErr
		}
		return MatchRegistry(d.registry, app.DetectTarget, app.VersionRegex)

	case DetectPackage:
		if d.OSFamily != "linux" {
			return "", errors.New("package detection only works on Linux")
		}
		if !packageNameRe.MatchString(app.DetectTarget) {
			return "", fmt.Errorf("invalid package name %q", app.DetectTarget)
		}
		res, err := d.T.Run(ctx, transport.Command{Shell: transport.POSIX, Script: packageScript(app.DetectTarget)})
		if err != nil {
			return "", err
		}
		return ParsePackageOutput(string(res.Stdout), app.VersionRegex)

	case DetectFile:
		res, err := d.T.Run(ctx, fileVersionScript(d.OSFamily, app.DetectTarget))
		if err != nil {
			return "", err
		}
		return ParseTextOutput(string(res.Stdout), app.VersionRegex)

	case DetectCommand:
		res, err := d.T.Run(ctx, commandScript(d.OSFamily, app.DetectTarget))
		if err != nil {
			return "", err
		}
		return ParseTextOutput(string(res.Stdout), app.VersionRegex)
	}
	return "", fmt.Errorf("unknown detect_kind %q", app.DetectKind)
}
