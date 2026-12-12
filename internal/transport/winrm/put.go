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
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// chunkBytes is how many raw bytes one upload command carries. It must be
// a multiple of 3 so each chunk base64-encodes without "=" padding; the
// chunks then concatenate into one valid base64 document. 5700 bytes
// become 7600 base64 characters, which with the redirect prefix stays
// safely under cmd.exe's 8191-character limit (checked in tests).
const chunkBytes = 5700

// Put uploads r to dst on the server.
//
// WinRM can only run commands, so the file travels as text:
//
//  1. Each chunk is appended to a staging file in %TEMP% with cmd.exe's
//     built-in echo. Base64 uses only [A-Za-z0-9+/=], none of which cmd.exe
//     treats specially, so no quoting is needed. We use echo rather than a
//     PowerShell command per chunk because starting powershell.exe costs
//     up to a second, and a large file has thousands of chunks. The
//     redirect is written first (">>file echo DATA") because "echo DATA1>>file"
//     would make cmd.exe read the trailing digit as a stream number.
//  2. One PowerShell command decodes the staging file into dst, deletes
//     the staging file, and compares the SHA-256 of dst with the hash we
//     computed while sending. A mismatch fails the upload, so a truncated
//     or corrupted transfer can never be mistaken for success.
//
// A large file takes thousands of commands, so one refused or lost request
// must not end the upload: appendChunk retries it in a new shell.
//
// All chunks run in one WinRM shell to avoid creating a shell per chunk.
// The whole file is decoded in memory on the server, which is fine for
// scripts and installers up to some hundreds of MB.
//
// mode is ignored: Windows has no POSIX permission bits. A relative dst
// is relative to the user's profile directory.
func (c *Client) Put(ctx context.Context, dst string, r io.Reader, _ fs.FileMode) error {
	if dst == "" {
		return errors.New("winrm: empty destination path")
	}
	staging := tempName(".b64")
	sess, err := c.r.session()
	if err != nil {
		return fmt.Errorf("winrm: open shell: %w", err)
	}
	// sess is replaced after a failed chunk, so close whichever is current.
	defer func() { _ = sess.close() }()

	runOK := func(line, what string) error {
		var stderr strings.Builder
		code, err := sess.run(ctx, line, io.Discard, &stderr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("winrm: put %s: %w", dst, ctxErr)
		}
		if err != nil {
			return fmt.Errorf("winrm: put %s: %s: %w", dst, what, err)
		}
		if code != 0 {
			return fmt.Errorf("winrm: put %s: %s exited %d: %s", dst, what, code, strings.TrimSpace(stderr.String()))
		}
		return nil
	}

	// Create (or truncate) the staging file, so an empty upload works.
	if err := runOK(createStagingCommand(staging), "create staging file"); err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_, _ = sess.run(context.Background(), `del /f /q "%TEMP%\`+staging+`"`, io.Discard, io.Discard)
		}
	}()

	h := sha256.New()
	buf := make([]byte, chunkBytes)
	var staged int64 // bytes in the staging file so far
	for {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			h.Write(buf[:n])
			if sess, err = c.appendChunk(ctx, sess, staging, buf[:n], staged); err != nil {
				return fmt.Errorf("winrm: put %s: append chunk at byte %d: %w", dst, staged, err)
			}
			staged += stagedLen(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("winrm: put %s: read source: %w", dst, rerr)
		}
	}

	// The finalize script deletes the staging file itself.
	cleanup = false
	sum := hex.EncodeToString(h.Sum(nil))
	return runOK(transport.PowerShellCommandLine(finalizeScript(staging, dst, sum)), "decode and verify")
}

// chunkAttempts is how often one chunk is tried, and chunkRetryDelay the
// wait before the first retry (it doubles each time: 1+2+4+8 s in all).
const chunkAttempts = 5

var chunkRetryDelay = time.Second // a variable so tests need not wait

// appendChunk appends chunk to the staging file, which holds staged bytes.
//
// Appending twice would corrupt the file, and an error does not say whether
// the command ran: the request may have been refused, or only its answer
// lost. So before a retry we ask for the file's size and send the chunk
// again only if it is not there. Put's SHA-256 check still guards the whole.
//
// The retry uses a new shell because the old one may be what broke. It
// returns the session to use from now on, which is never nil.
func (c *Client) appendChunk(ctx context.Context, sess session, staging string, chunk []byte, staged int64) (session, error) {
	want := staged + stagedLen(len(chunk))
	delay := chunkRetryDelay
	var lastErr error
	for attempt := 1; ; attempt++ {
		send := true
		if attempt > 1 {
			size, err := stagingSize(ctx, sess, staging)
			switch {
			case err != nil:
				lastErr, send = err, false
			case size == want:
				return sess, nil // it did run; only the answer was lost
			case size != staged:
				return sess, fmt.Errorf("staging file has %d bytes, want %d; after: %w", size, staged, lastErr)
			}
		}
		if send {
			var stderr strings.Builder
			code, err := sess.run(ctx, appendChunkCommand(staging, chunk), io.Discard, &stderr)
			if err == nil && code == 0 {
				return sess, nil
			}
			if err == nil {
				// The command ran and failed (disk full, say): no retry.
				return sess, fmt.Errorf("exited %d: %s", code, strings.TrimSpace(stderr.String()))
			}
			lastErr = err
		}
		if ctx.Err() != nil {
			return sess, ctx.Err()
		}
		if attempt == chunkAttempts {
			return sess, fmt.Errorf("failed %d times: %w", attempt, lastErr)
		}
		select {
		case <-ctx.Done():
			return sess, ctx.Err()
		case <-time.After(delay):
		}
		delay *= 2
		if fresh, err := c.r.session(); err == nil {
			_ = sess.close()
			sess = fresh
		}
	}
}

// stagedLen is how many bytes n raw bytes take in the staging file: their
// base64 plus the CRLF that echo adds.
func stagedLen(n int) int64 { return int64(base64.StdEncoding.EncodedLen(n)) + 2 }

// stagingSize returns the size of the staging file in bytes.
func stagingSize(ctx context.Context, sess session, staging string) (int64, error) {
	var out strings.Builder
	code, err := sess.run(ctx, stagingSizeCommand(staging), &out, io.Discard)
	if err != nil {
		return 0, fmt.Errorf("read staging file size: %w", err)
	}
	n, perr := strconv.ParseInt(strings.TrimSpace(out.String()), 10, 64)
	if code != 0 || perr != nil {
		return 0, fmt.Errorf("read staging file size: exited %d, output %q", code, out.String())
	}
	return n, nil
}

// stagingSizeCommand prints the file's size: %~zI is cmd.exe's "size of".
func stagingSizeCommand(staging string) string {
	return `for %I in ("%TEMP%\` + staging + `") do @echo %~zI`
}

func createStagingCommand(staging string) string {
	return `type nul >"%TEMP%\` + staging + `"`
}

// appendChunkCommand returns a cmd.exe line appending the base64 of chunk
// (plus CRLF, which the decoder ignores) to the staging file.
func appendChunkCommand(staging string, chunk []byte) string {
	return `>>"%TEMP%\` + staging + `" echo ` + base64.StdEncoding.EncodeToString(chunk)
}

// finalizeScript is the PowerShell that turns the staging file into dst.
// It uses only .NET calls available in PowerShell 4.0 (Windows Server
// 2012 R2): Get-FileHash would need 4.0 too, but the .NET form makes the
// requirement obvious. Convert.FromBase64String skips whitespace, so the
// CRLFs echo added between chunks are harmless.
func finalizeScript(staging, dst, sha256Hex string) string {
	return `$ErrorActionPreference = 'Stop'
$src = Join-Path $env:TEMP ` + psQuote(staging) + `
$dst = ` + psQuote(dst) + `
try {
    $bytes = [Convert]::FromBase64String([IO.File]::ReadAllText($src))
    [IO.File]::WriteAllBytes($dst, $bytes)
} finally {
    Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
}
$sha = [Security.Cryptography.SHA256]::Create()
$got = ([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($dst))) -replace '-', '').ToLowerInvariant()
if ($got -ne ` + psQuote(sha256Hex) + `) {
    [Console]::Error.WriteLine("SHA-256 mismatch after upload: got $got")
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
