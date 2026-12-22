package sshca

import (
	"context"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// SetupOptions says what the setup does on a server.
type SetupOptions struct {
	// Account is the login (or, with Group, the group) that gets the
	// passwordless sudo rule. Empty means no sudo rule.
	Account string
	Group   bool
	// Refresh installs the hourly CA key refresh. It needs PublicURL.
	Refresh   bool
	PublicURL string
	// TLSPin is Patchwright's own TLS key (sha256//base64) when its
	// certificate is self-signed, so the server's refresh can verify it.
	TLSPin string
}

// A name that goes on a command line: letters, digits and the punctuation
// of Windows-style, UPN and group names. No quotes, spaces or shell syntax.
var accountRE = regexp.MustCompile(`^[A-Za-z0-9._@\\-]{1,128}$`)

// ValidAccount reports whether name can be given to the script.
func ValidAccount(name string) bool { return accountRE.MatchString(name) }

var urlRE = regexp.MustCompile(`^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~/-]*)?$`)

// SetupServer runs the host setup script on a server that tr is connected
// to, the way an administrator would by hand: it uploads the script and the
// current CA public keys to the login's home directory, runs the script as
// root with sudo (the connection must be able to: see the caller), and
// removes the files. It returns the script's output. The CA keys are public;
// a sudo password the connection uses is never part of a command line.
func (s *Service) SetupServer(ctx context.Context, tr transport.Transport, o SetupOptions) (string, error) {
	if o.Account != "" && !ValidAccount(o.Account) {
		return "", fmt.Errorf("the account name %q has characters the setup cannot pass safely", o.Account)
	}
	if o.Refresh && !urlRE.MatchString(o.PublicURL) {
		return "", fmt.Errorf("the hourly refresh needs Patchwright's public address (PATCHWRIGHT_PUBLIC_URL), which is %q", o.PublicURL)
	}
	if o.TLSPin != "" && !strings.HasPrefix(o.TLSPin, "sha256//") {
		return "", fmt.Errorf("bad TLS pin")
	}
	keys, err := s.TrustedKeys(ctx)
	if err != nil {
		return "", err
	}
	script := strings.ReplaceAll(hostScript, urlPlaceholder, o.PublicURL)

	home, err := tr.Run(ctx, transport.Command{Shell: transport.POSIX, Script: `printf %s "$HOME"`, Timeout: time.Minute})
	if err != nil || home.ExitCode != 0 || len(home.Stdout) == 0 {
		return "", fmt.Errorf("find the login's home directory: %v %s", err, home.Stderr)
	}
	dir := strings.TrimSpace(string(home.Stdout))
	if !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, " '\"\\$`;&|<>\n") {
		return "", fmt.Errorf("the login's home directory %q is not one the setup can use", dir)
	}
	sh, kf := dir+"/.patchwright-setup-ssh-ca.sh", dir+"/.patchwright-ca-keys"
	cleanup := func() {
		_, _ = tr.Run(context.WithoutCancel(ctx), transport.Command{Shell: transport.POSIX, Script: "rm -f " + sh + " " + kf, Timeout: time.Minute})
	}
	defer cleanup()
	if err := tr.Put(ctx, sh, strings.NewReader(script), fs.FileMode(0o600)); err != nil {
		return "", fmt.Errorf("upload the setup script: %w", err)
	}
	if err := tr.Put(ctx, kf, strings.NewReader(keys), fs.FileMode(0o600)); err != nil {
		return "", fmt.Errorf("upload the CA keys: %w", err)
	}
	args := []string{"--yes", "--key-file", kf}
	if o.Account != "" {
		if o.Group {
			args = append(args, "--group", o.Account)
		} else {
			args = append(args, "--user", o.Account)
		}
		args = append(args, "--sudo-nopasswd")
	}
	if o.Refresh {
		args = append(args, "--url", o.PublicURL, "--refresh")
		if o.TLSPin != "" {
			args = append(args, "--tls-pin", o.TLSPin)
		}
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	res, err := tr.Run(ctx, transport.Command{Shell: transport.POSIX, Sudo: true, Timeout: 3 * time.Minute,
		Script: "sh " + sh + " " + strings.Join(q, " ")})
	text := strings.TrimSpace(string(res.Stdout) + string(res.Stderr))
	if err != nil {
		return text, fmt.Errorf("run the setup script: %w", err)
	}
	if res.ExitCode != 0 {
		return text, fmt.Errorf("the setup script failed (exit %d): %s", res.ExitCode, lastLine(text))
	}
	return text, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return s
}
