package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/wilminator/patchwright/internal/transport"
)

// abortGrace is how long Run waits, after cancelling a command, for the
// session's output goroutines to finish. A well-behaved server closes the
// channel immediately; this only guards against one that does not.
const abortGrace = 5 * time.Second

// Run executes cmd and waits for it to finish.
//
// A non-zero exit code is not an error: it is reported in Result.ExitCode
// and the driver decides what it means (apt and dnf use exit codes to say
// "updates available"). Run returns an error only when the command could
// not be run or its outcome is unknown: connection lost, context cancelled,
// timeout.
//
// An empty cmd.Shell is treated as transport.POSIX.
//
// Cancellation: when ctx ends we send SIGKILL and close the session. Note
// that OpenSSH ignores signal requests before version 7.9 and, because we
// do not allocate a terminal, the remote process does not get SIGHUP
// either; it may keep running on the server. We still return promptly.
func (c *Client) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}

	var line string
	var stdin io.Reader
	switch cmd.Shell {
	case transport.POSIX, "":
		script := cmd.Script
		if cmd.Private {
			// Read the whole script, then run it: a command in it that
			// reads standard input finds it at its end.
			script, stdin = `eval "$(cat)"`, strings.NewReader(cmd.Script)
		}
		sudo := c.useSudo(cmd)
		line = posixCommandLine(script, sudo)
		if sudo && c.cfg.SudoPassword != "" {
			// sudo reads one line (the password) and leaves the rest of
			// standard input for the command, so a Private script that
			// follows is still read by `cat`.
			line = "sudo -S -p '' " + strings.TrimPrefix(line, "sudo -n ")
			pw := strings.NewReader(c.cfg.SudoPassword + "\n")
			if stdin != nil {
				stdin = io.MultiReader(pw, stdin)
			} else {
				stdin = pw
			}
		}
	case transport.PowerShell:
		script := transport.PreparePowerShell(cmd.Script)
		line = transport.PowerShellCommandLine(script)
		if !transport.FitsCommandLine(line) {
			// Too long for cmd.exe: upload the script and run it with
			// -File. A relative path lands in the user's home directory
			// for both SFTP and the SSH session, so we need not know
			// where %TEMP% is.
			name := ".patchwright-" + randomHex(8) + ".ps1"
			if err := c.Put(ctx, name, bytes.NewReader(transport.PowerShellFileBytes(script)), 0o600); err != nil {
				return transport.Result{}, fmt.Errorf("ssh: upload long PowerShell script: %w", err)
			}
			defer c.removeQuietly(name)
			line = transport.PowerShellFileCommandLine(name)
		}
	default:
		return transport.Result{}, fmt.Errorf("ssh: unsupported shell %q", cmd.Shell)
	}
	return c.exec(ctx, line, stdin, cmd.Stdout, cmd.Stderr)
}

// useSudo decides whether to prefix sudo. All three must hold: the command
// needs root, the credential is allowed to use sudo, and we are not
// already root (root often has no sudo installed, e.g. minimal containers).
func (c *Client) useSudo(cmd transport.Command) bool {
	return cmd.Sudo && c.cfg.Sudo && c.cfg.Username != "root"
}

// posixCommandLine wraps script so the remote login shell, whatever it is
// (bash, zsh, fish...), hands it unchanged to /bin/sh.
//
// "sudo -n" (non-interactive) makes sudo fail immediately with an error
// instead of waiting for a password prompt that nobody will answer.
func posixCommandLine(script string, sudo bool) string {
	line := "sh -c " + shellQuote(script)
	if sudo {
		line = "sudo -n " + line
	}
	return line
}

// shellQuote quotes s for a POSIX shell. Inside single quotes nothing is
// special, so the only character to handle is the single quote itself:
// end the quoted string, add an escaped quote, and start a new one.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// exec runs one command line in a new session. stdin may be nil.
func (c *Client) exec(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) (transport.Result, error) {
	if err := ctx.Err(); err != nil {
		return transport.Result{}, fmt.Errorf("ssh: %w", err)
	}
	sess, err := c.conn.NewSession()
	if err != nil {
		return transport.Result{}, fmt.Errorf("ssh: open session: %w", err)
	}
	defer sess.Close()

	var outBuf, errBuf bytes.Buffer
	sess.Stdin = stdin
	sess.Stdout = &teeWriter{buf: &outBuf, w: stdout}
	sess.Stderr = &teeWriter{buf: &errBuf, w: stderr}

	if err := sess.Start(line); err != nil {
		return transport.Result{}, fmt.Errorf("ssh: start command: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		select {
		case <-done:
			// Output goroutines are finished; the buffers are safe to read.
			return transport.Result{ExitCode: -1, Stdout: outBuf.Bytes(), Stderr: errBuf.Bytes()},
				fmt.Errorf("ssh: command aborted: %w", ctx.Err())
		case <-time.After(abortGrace):
			return transport.Result{ExitCode: -1}, fmt.Errorf("ssh: command aborted: %w", ctx.Err())
		}
	}

	res := transport.Result{Stdout: outBuf.Bytes(), Stderr: errBuf.Bytes()}
	var exitErr *ssh.ExitError
	switch {
	case err == nil:
		return res, nil
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
		if exitErr.Signal() != "" && res.ExitCode == 0 {
			// Killed by a signal: never report that as success.
			res.ExitCode = -1
		}
		return res, nil
	default:
		// Includes *ssh.ExitMissingError: the server closed the session
		// without telling us how the command ended.
		res.ExitCode = -1
		return res, fmt.Errorf("ssh: command did not complete: %w", err)
	}
}

// teeWriter captures output and also streams it to an optional writer.
// Unlike io.MultiWriter it ignores errors from the stream: a broken job
// log must not abort a package installation halfway through.
type teeWriter struct {
	buf *bytes.Buffer
	w   io.Writer
	mu  sync.Mutex
}

func (t *teeWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf.Write(p)
	if t.w != nil {
		_, _ = t.w.Write(p)
	}
	return len(p), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
