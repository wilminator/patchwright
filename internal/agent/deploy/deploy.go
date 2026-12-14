// Package deploy generates the scripts the server's deploy_agent job runs
// over SSH or WinRM to install patchwright-agent on a machine that does not
// have it yet. It is pure string building, so it is easy to test and to show
// to an admin who wants to run the same steps by hand.
//
// What the scripts do:
//
//  1. Download the binary for the target's OS/arch from the Patchwright
//     server: <baseURL>/agent/v1/download/{os}/{arch}.
//  2. Verify its SHA-256 against an expected value. If the caller passed one
//     (Params.SHA256), that is a real authenticity check, because the value
//     came over the already-trusted SSH/WinRM channel. Otherwise the script
//     fetches "<url>.sha256" from the same server, which only protects
//     against truncated or corrupted downloads. Prefer passing SHA256.
//  3. Run `patchwright-agent install`, which enrolls (pinning the CA
//     fingerprint), copies itself to its permanent location, creates the
//     dedicated service account ("patchwright" with sudo rights on Linux,
//     "patchwright-svc" in Administrators on Windows) and registers the
//     service to run as it. Params.RunAs/SudoMode/GMSA override those
//     defaults; empty values let the agent pick, so the server and a
//     hand-run install always behave the same (docs/agent.md).
//
// The enrollment token is passed via the PATCHWRIGHT_ENROLL_TOKEN
// environment variable rather than argv, so it does not show up in `ps`.
// It must not reach the host's logs either:
//
//   - Linux: the token is in the script text, so run the script with
//     transport.Command.Private, which keeps it off the sudo command line.
//   - Windows: script block logging records script text, so upload the
//     token to a file and pass its path as Params.TokenFile. The script
//     reads and deletes it.
//
// Callers must not write a script that holds the token to job logs. The
// token is single-use and short-lived, which limits the damage if it leaks
// anyway.
//
// The commands assume they run as root (use transport.Command.Sudo) on Linux
// and as an Administrator on Windows.
package deploy

import (
	"fmt"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// TokenEnv is the environment variable `patchwright-agent install` reads
// the enrollment token from when --token is not given.
const TokenEnv = "PATCHWRIGHT_ENROLL_TOKEN"

// Params are the inputs to Script.
type Params struct {
	OS      string // "linux" or "windows"
	BaseURL string // e.g. "https://patchwright.example.com" (no trailing path)
	// Servers are the gateway addresses (host:port), primary first; each
	// becomes one --server flag. Server is the older single-address form,
	// used when Servers is empty.
	Servers []string
	Server  string
	Token   string // one-time enrollment token
	// TokenFile (Windows) is a file on the target that holds the token.
	// The script then reads it from there, deletes the file, and does not
	// contain Token.
	TokenFile     string
	CAFingerprint string // "SHA256:<hex>"
	// Pin, when set, makes the script accept the web server's self-signed
	// certificate if (and only if) it matches. Empty means the certificate
	// must be trusted by the machine as usual.
	Pin TLSPin
	// SHA256 optionally maps "os/arch" (e.g. "linux/arm64") to the expected
	// lowercase hex digest of that binary.
	SHA256 map[string]string

	// Optional install choices, passed through as flags when set:
	RunAs    string // --run-as: "service" (default), "root" (Linux), "system" (Windows)
	SudoMode string // --sudo-mode (Linux): "full" (default) or "restricted"
	GMSA     string // --gmsa (Windows): DOMAIN\name$
	Proxy    string // --proxy: http://[user:pass@]host:port or "env"
	// AllowUnsigned adds --allow-unsigned-updates: the server serves
	// unsigned (local build) agents, so the agent must accept them.
	AllowUnsigned bool
}

// TLSPin identifies the self-signed certificate Patchwright's web server
// presents, so a machine that does not trust it can still download the agent
// safely. SPKI is curl's "sha256//base64" public-key pin; CertSHA256 is the
// lowercase hex SHA-256 of the DER certificate (used by PowerShell).
type TLSPin struct {
	SPKI       string
	CertSHA256 string
}

// IsSet reports whether a pin is present.
func (t TLSPin) IsSet() bool { return t.SPKI != "" && t.CertSHA256 != "" }

const pwPinType = `using System; using System.Net.Security; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class PwPin {
  public static string Pin;
  public static RemoteCertificateValidationCallback Callback = new RemoteCertificateValidationCallback(Check);
  static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (e == SslPolicyErrors.None) return true;
    using (var h = SHA256.Create()) { return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "").ToLowerInvariant() == Pin; }
  }
}`

// WindowsPinSnippet is PowerShell (multi-line) that makes this session
// accept only the pinned certificate, or any certificate Windows trusts.
func (t TLSPin) WindowsPinSnippet() string {
	if !t.IsSet() {
		return ""
	}
	return "Add-Type -TypeDefinition " + psQuote(pwPinType) + "\n[PwPin]::Pin = " + psQuote(t.CertSHA256) +
		"\n[Net.ServicePointManager]::ServerCertificateValidationCallback = [PwPin]::Callback\n"
}

// WindowsPinOneLiner is WindowsPinSnippet on one line, for pasted commands.
// The C# source is joined with spaces: a "; " inside it would not compile.
func (t TLSPin) WindowsPinOneLiner() string {
	if !t.IsSet() {
		return ""
	}
	return "Add-Type -TypeDefinition " + psQuote(strings.Join(strings.Fields(pwPinType), " ")) + "; [PwPin]::Pin = " + psQuote(t.CertSHA256) +
		"; [Net.ServicePointManager]::ServerCertificateValidationCallback = [PwPin]::Callback"
}

// serverFlags renders one --server flag per gateway address.
func (p Params) serverFlags(quote func(string) string) string {
	list := p.Servers
	if len(list) == 0 {
		list = []string{p.Server}
	}
	var b strings.Builder
	for i, s := range list {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("--server " + quote(s))
	}
	return b.String()
}

// installFlags renders the optional flags, quoted with quote.
func (p Params) installFlags(quote func(string) string) string {
	var b strings.Builder
	for _, f := range []struct{ name, val string }{
		{"--run-as", p.RunAs}, {"--sudo-mode", p.SudoMode}, {"--gmsa", p.GMSA}, {"--proxy", p.Proxy},
	} {
		if f.val != "" {
			b.WriteString(" " + f.name + " " + quote(f.val))
		}
	}
	if p.AllowUnsigned {
		b.WriteString(" --allow-unsigned-updates")
	}
	return b.String()
}

// InstallScript returns the install script for osName ("linux" → POSIX sh,
// "windows" → PowerShell). downloadURL is the server's base URL; the script
// appends /agent/v1/download/{os}/{arch} itself because only the target
// knows its CPU architecture.
func InstallScript(osName, downloadURL, server, token, caFP string) string {
	return Script(Params{OS: osName, BaseURL: downloadURL, Server: server, Token: token, CAFingerprint: caFP})
}

// Script renders the install script for p. An unknown OS yields a script
// that fails with a clear message rather than an empty string.
func Script(p Params) string {
	base := strings.TrimRight(p.BaseURL, "/") + "/agent/v1/download/"
	switch p.OS {
	case "linux":
		return linuxScript(p, base)
	case "windows":
		return windowsScript(p, base)
	}
	return fmt.Sprintf("echo %s >&2; exit 1\n", shQuote("patchwright: unsupported OS "+p.OS))
}

func linuxScript(p Params, base string) string {
	var b strings.Builder
	b.WriteString("set -eu\n")
	b.WriteString(`case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "patchwright: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
`)
	fmt.Fprintf(&b, "URL=%s\"$ARCH\"\n", shQuote(base+"linux/"))
	// Expected digests, selected by arch at run time.
	fmt.Fprintf(&b, "case \"$ARCH\" in amd64) EXPECTED=%s ;; arm64) EXPECTED=%s ;; esac\n",
		shQuote(p.SHA256["linux/amd64"]), shQuote(p.SHA256["linux/arm64"]))
	b.WriteString("TMP=$(mktemp -d)\ntrap 'rm -rf \"$TMP\"' EXIT\n")
	if p.Pin.IsSet() {
		// Self-signed web certificate: curl checks it against the pinned
		// public key instead of a CA. wget cannot pin, so it is not used.
		fmt.Fprintf(&b, `fetch() {
  command -v curl >/dev/null 2>&1 || { echo "patchwright: need curl" >&2; exit 1; }
  curl -fsSL --retry 3 -k --pinnedpubkey %s -o "$2" "$1"
}
`, shQuote(p.Pin.SPKI))
	} else {
		b.WriteString(`fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  else echo "patchwright: need curl or wget" >&2; exit 1; fi
}
`)
	}
	b.WriteString(`
fetch "$URL" "$TMP/patchwright-agent"
if [ -z "$EXPECTED" ]; then
  fetch "$URL.sha256" "$TMP/sum"
  EXPECTED=$(cut -c1-64 "$TMP/sum")
fi
ACTUAL=$(sha256sum "$TMP/patchwright-agent" | cut -c1-64)
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "patchwright: checksum mismatch (got $ACTUAL, want $EXPECTED)" >&2; exit 1
fi
chmod 0755 "$TMP/patchwright-agent"
`)
	fmt.Fprintf(&b, "%s=%s \"$TMP/patchwright-agent\" install --force %s --ca-fingerprint %s%s\n",
		TokenEnv, shQuote(p.Token), p.serverFlags(shQuote), shQuote(p.CAFingerprint), p.installFlags(shQuote))
	return b.String()
}

func windowsScript(p Params, base string) string {
	var b strings.Builder
	b.WriteString(`$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # Invoke-WebRequest is very slow with the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if (-not [Environment]::Is64BitOperatingSystem) { throw 'patchwright: 32-bit Windows is not supported' }
# 14393 is Server 2016 and Windows 10 1607, the oldest the agent's Go version supports.
# Older Windows gets the agent with a warning: it might work.
$build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
if ($build -lt 14393) { Write-Output ("patchwright: warning: Windows build $build is older than Windows Server 2016 and Windows 10 version 1607, the oldest the agent is built for. The agent might work here, with no guarantee.") }
`)
	b.WriteString(p.Pin.WindowsPinSnippet())
	fmt.Fprintf(&b, "$url = %s\n", psQuote(base+"windows/amd64"))
	fmt.Fprintf(&b, "$expected = %s\n", psQuote(p.SHA256["windows/amd64"]))
	if p.TokenFile != "" {
		// First, so the file is gone whatever happens next.
		fmt.Fprintf(&b, "$env:%s = [IO.File]::ReadAllText(%s).Trim()\n", TokenEnv, psQuote(p.TokenFile))
		fmt.Fprintf(&b, "Remove-Item -Force -LiteralPath %s\n", psQuote(p.TokenFile))
	}
	b.WriteString(`$dir = Join-Path $env:TEMP ('patchwright-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
  $exe = Join-Path $dir 'patchwright-agent.exe'
  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $exe
  if (-not $expected) {
    $sumFile = Join-Path $dir 'sum'
    Invoke-WebRequest -UseBasicParsing -Uri ($url + '.sha256') -OutFile $sumFile
    $expected = (Get-Content -Raw $sumFile).Trim().Substring(0, 64)
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLowerInvariant()
  if ($actual -ne $expected.ToLowerInvariant()) { throw "patchwright: checksum mismatch (got $actual, want $expected)" }
`)
	if p.GMSA != "" {
		// A computer learns its group memberships from its Kerberos ticket.
		// If it was just added to the gMSA's hosts group, its current
		// ticket predates that and the DC would refuse the password.
		// Purging the computer account's tickets (logon session 0x3e7 is
		// SYSTEM) makes Windows get a fresh one with the new group.
		b.WriteString("  & (Join-Path $env:SystemRoot 'System32\\klist.exe') -li 0x3e7 purge | Out-Null\n")
	}
	if p.TokenFile == "" {
		fmt.Fprintf(&b, "  $env:%s = %s\n", TokenEnv, psQuote(p.Token))
	}
	fmt.Fprintf(&b, "  & $exe install --force %s --ca-fingerprint %s%s\n", p.serverFlags(psQuote), psQuote(p.CAFingerprint), p.installFlags(psQuote))
	b.WriteString(`  if ($LASTEXITCODE -ne 0) { throw "patchwright: install failed with exit code $LASTEXITCODE" }
} finally {
  Remove-Item Env:\` + TokenEnv + ` -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force -Path $dir -ErrorAction SilentlyContinue
}
# A download folder that cannot be removed yet (seen on Server 2012 R2) is
# no reason to fail: every real failure above has already thrown.
exit 0
`)
	return b.String()
}

// shQuote wraps s in single quotes for POSIX sh. Inside single quotes
// nothing is special except the quote itself, which becomes '\”.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// psQuote wraps s in PowerShell single quotes.
func psQuote(s string) string { return transport.QuotePowerShell(s) }
