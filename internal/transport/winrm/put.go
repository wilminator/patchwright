package winrm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/wilminator/patchwright/internal/transport"
)

// inputBytes is how many raw bytes one request of an upload carries. They
// are base64-encoded twice, once by us and once by WinRM's SOAP message, so
// 180,000 become 320,000 characters. Windows refuses messages over 500 KB
// (MaxEnvelopeSizekb).
const inputBytes = 180_000

// Put uploads r to dst on the server.
//
// WinRM has no file transfer, but a command can have standard input. Put
// starts one PowerShell that reads the file from there, one line of base64
// per request, and writes it next to dst. The last line is "." and the
// SHA-256 of everything sent. The script compares it with the hash of the
// file it wrote and only then replaces dst, so a truncated or corrupted
// transfer can never be mistaken for success and never damages dst.
//
// It is one command on purpose. Windows limits the operations of one user
// (1,500 by default), which an upload made of many commands runs into.
//
// mode is ignored: Windows has no POSIX permission bits. A relative dst
// is relative to the user's profile directory.
func (c *Client) Put(ctx context.Context, dst string, r io.Reader, _ fs.FileMode) error {
	if dst == "" {
		return errors.New("winrm: empty destination path")
	}
	part := dst + "." + tempName(".part")
	line := transport.PowerShellCommandLine(receiveScript(dst, part))
	if !transport.FitsCommandLine(line) {
		return fmt.Errorf("winrm: put %s: path too long", dst)
	}
	var stderr strings.Builder
	code, err := c.r.runInput(ctx, line, uploadLines(r), io.Discard, &stderr)
	if err != nil {
		// The script was stopped, so it could not clean up after itself.
		c.removeQuietly(part)
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return fmt.Errorf("winrm: put %s: %w", dst, err)
	}
	if code != 0 {
		return fmt.Errorf("winrm: put %s: exited %d: %s", dst, code, transport.ErrorText([]byte(stderr.String())))
	}
	return nil
}

// uploadLines returns a function that yields the lines receiveScript reads:
// the base64 of r, then the end line, then io.EOF.
func uploadLines(r io.Reader) func() ([]byte, error) {
	h := sha256.New()
	buf := make([]byte, inputBytes)
	ended, done := false, false
	return func() ([]byte, error) {
		if done {
			return nil, io.EOF
		}
		if !ended {
			n, err := io.ReadFull(r, buf)
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				ended = true
			} else if err != nil {
				return nil, fmt.Errorf("read source: %w", err)
			}
			if n > 0 {
				h.Write(buf[:n])
				line := base64.StdEncoding.AppendEncode(nil, buf[:n])
				return append(line, '\r', '\n'), nil
			}
		}
		done = true
		return []byte("." + hex.EncodeToString(h.Sum(nil)) + "\r\n"), nil
	}
}

// receiveScript is the PowerShell that writes standard input to part,
// verifies it and renames it to dst. It uses only .NET calls that exist in
// PowerShell 4.0 (Windows Server 2012 R2). Without the end line the upload
// was cut off, and the script fails.
func receiveScript(dst, part string) string {
	return `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # else stderr gets progress records
$dst = ` + psQuote(dst) + `
$part = ` + psQuote(part) + `
try {
    $in = New-Object IO.StreamReader([Console]::OpenStandardInput())
    $want = $null
    $out = [IO.File]::Create($part)
    try {
        while ($null -ne ($line = $in.ReadLine())) {
            if ($line.StartsWith('.')) { $want = $line.Substring(1); break }
            $b = [Convert]::FromBase64String($line)
            $out.Write($b, 0, $b.Length)
        }
    } finally { $out.Close() }
    if (-not $want) { throw 'upload was cut off' }
    $f = [IO.File]::OpenRead($part)
    try { $got = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($f)) -replace '-', '').ToLowerInvariant() } finally { $f.Close() }
    if ($got -ne $want) { throw "SHA-256 mismatch after upload: got $got" }
    [IO.File]::Delete($dst)
    [IO.File]::Move($part, $dst)
} catch {
    [Console]::Error.WriteLine($_.Exception.GetBaseException().Message)
    try { [IO.File]::Delete($part) } catch { }
    exit 1
}
exit 0
`
}

// psQuote makes s a PowerShell single-quoted string literal. Inside single
// quotes PowerShell expands nothing; a quote is escaped by doubling it.
// PowerShell also treats the typographic quotes U+2018/U+2019 as single
// quotes, so those are doubled too.
func psQuote(s string) string {
	r := strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’")
	return "'" + r.Replace(s) + "'"
}

// tempName returns a random file name with the given extension. Random
// names keep concurrent jobs on the same server from colliding.
func tempName(ext string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "patchwright-" + hex.EncodeToString(b) + ext
}
