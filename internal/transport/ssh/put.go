package ssh

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/pkg/sftp"
)

// Put copies r to dst on the server using SFTP.
//
// SFTP is used (rather than piping into "cat > file") because it needs no
// shell, so it works the same on Linux and on Windows OpenSSH, and it
// reports write errors precisely. On Windows write paths with forward
// slashes, e.g. "C:/Windows/Temp/x.ps1". A relative dst is relative to the
// user's home directory.
//
// The file is written as the connecting user, not through sudo, so dst
// must be writable by that user: upload to a temporary location and move
// it with a sudo command if it must end up somewhere privileged.
//
// mode is applied before any data is written, so a file meant to be
// private never exists with wider permissions. Windows has no POSIX modes;
// there a chmod failure is ignored.
func (c *Client) Put(ctx context.Context, dst string, r io.Reader, mode fs.FileMode) error {
	sc, err := c.sftpClient()
	if err != nil {
		return err
	}
	f, err := sc.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("ssh: sftp create %s: %w", dst, err)
	}
	if mode != 0 {
		if err := f.Chmod(mode.Perm()); err != nil && !looksLikeWindowsPath(dst) {
			_ = f.Close()
			return fmt.Errorf("ssh: sftp chmod %s: %w", dst, err)
		}
	}
	_, err = io.Copy(f, ctxReader{ctx: ctx, r: r})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("ssh: sftp write %s: %w", dst, err)
	}
	return nil
}

// sftpClient opens the SFTP subsystem on first use and reuses it. Most
// jobs never upload anything, so we do not open it in Dial.
func (c *Client) sftpClient() (*sftp.Client, error) {
	c.sftpMu.Lock()
	defer c.sftpMu.Unlock()
	if c.sftp != nil {
		return c.sftp, nil
	}
	sc, err := sftp.NewClient(c.conn)
	if err != nil {
		return nil, fmt.Errorf("ssh: start sftp: %w", err)
	}
	c.sftp = sc
	return sc, nil
}

// removeQuietly deletes a temporary file, ignoring errors: cleanup failing
// must not turn a successful command into a failed one.
func (c *Client) removeQuietly(path string) {
	if sc, err := c.sftpClient(); err == nil {
		_ = sc.Remove(path)
	}
}

// looksLikeWindowsPath reports whether p starts with a drive letter, as in
// "C:/..." or "/C:/..." (the form Windows OpenSSH's SFTP server uses).
func looksLikeWindowsPath(p string) bool {
	if len(p) > 0 && p[0] == '/' {
		p = p[1:]
	}
	return len(p) >= 2 && p[1] == ':' &&
		((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z'))
}

// ctxReader stops a copy as soon as the context is cancelled, checking
// before each read.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
