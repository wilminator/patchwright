package winrpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// Put copies r to dst on the server through an administrative share.
//
// Unlike WinRM, which has to send files as base64 text through commands,
// SMB is a file protocol: this is a plain streamed write, as fast as the
// network allows. SMB signing (always on here) protects every block
// against tampering, so no separate checksum pass is needed.
//
// dst must be an absolute path with a drive letter, e.g.
// C:\ProgramData\Patchwright\x\worker.ps1, which maps to the C$ share.
// Its directory must already exist, as with the other transports. mode
// is ignored: Windows has no POSIX permission bits, and files inherit the
// ACL of their directory.
func (c *Client) Put(ctx context.Context, dst string, r io.Reader, _ fs.FileMode) error {
	p, err := sharePath(dst)
	if err != nil {
		return err
	}
	if err := c.r.writeFile(ctx, p, r); err != nil {
		return fmt.Errorf("rpc: write %s: %w", dst, err)
	}
	return nil
}

// sharePath maps a Windows path to its administrative share:
// C:\a\b -> C$ + a\b. Forward slashes are accepted.
//
// Relative paths are refused. Over WinRM and SSH they are relative to the
// user's profile, but commands here run as LocalSystem, whose "home" is
// C:\Windows\System32; guessing would put files somewhere surprising.
func sharePath(p string) (winPath, error) {
	p = strings.ReplaceAll(p, "/", `\`)
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || !isLetter(p[0]) {
		return winPath{}, fmt.Errorf("rpc: %q is not an absolute path like C:\\dir\\file", p)
	}
	rel := strings.TrimLeft(p[3:], `\`)
	if rel == "" || strings.HasSuffix(rel, `\`) {
		return winPath{}, fmt.Errorf("rpc: %q names a directory, not a file", p)
	}
	for _, part := range strings.Split(rel, `\`) {
		if part == ".." {
			return winPath{}, errors.New(`rpc: ".." is not allowed in paths`)
		}
	}
	return winPath{share: strings.ToUpper(p[:1]) + "$", rel: rel}, nil
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
