// Package ssh implements transport.Transport over SSH, for Linux servers and
// for Windows servers running the OpenSSH Server feature.
//
// One Client is one authenticated SSH connection. Every Run opens a new SSH
// "session" (a channel multiplexed over that connection), so a job can run
// many commands without paying for a new TCP and key exchange each time.
// File uploads use SFTP over the same connection.
package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/wilminator/patchwright/internal/transport"
)

// DefaultPort is the standard SSH port, used when Config.Port is zero.
const DefaultPort = 22

// DefaultDialTimeout bounds the TCP connect plus SSH handshake when
// Config.DialTimeout is zero. An unreachable server should fail a job in
// seconds, not hang it until the operating system gives up (minutes).
const DefaultDialTimeout = 30 * time.Second

// ErrHostKeyMismatch means the server presented a host key whose
// fingerprint differs from the one pinned on the server record. That is
// either a reinstalled server or a man-in-the-middle; we cannot tell which,
// so we refuse to send credentials. An admin resets the pin to accept the
// new key (decision 10 in docs/decisions.md). Test with errors.Is; use
// errors.As with *HostKeyMismatchError to learn both fingerprints.
var ErrHostKeyMismatch = errors.New("ssh: host key fingerprint mismatch")

// HostKeyMismatchError carries the pinned and the presented fingerprint so
// callers can record what the server offered (docs/maintenance/ssh-host-keys.md). It
// matches ErrHostKeyMismatch with errors.Is.
type HostKeyMismatchError struct {
	Pinned    string // "SHA256:..." on the server record
	Presented string // "SHA256:..." the server sent in this handshake
	RemoteIP  string // IP address the TCP connection reached
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("%s: pinned %s, server at %s presented %s", ErrHostKeyMismatch, e.Pinned, e.RemoteIP, e.Presented)
}

// Is makes errors.Is(err, ErrHostKeyMismatch) true.
func (e *HostKeyMismatchError) Is(target error) bool { return target == ErrHostKeyMismatch }

// Config describes how to reach and authenticate to one server.
type Config struct {
	Address string // host name or IP address
	Port    int    // 0 means DefaultPort

	Username string
	// Password enables password and keyboard-interactive authentication.
	// Many servers (and most Windows OpenSSH setups) only advertise
	// keyboard-interactive for passwords, so we offer both.
	Password string
	// PrivateKey is a PEM or OpenSSH-format private key. Tried before the
	// password when both are set.
	PrivateKey string
	Passphrase string // decrypts PrivateKey if it is encrypted
	// Certificate is an authorized_keys-format OpenSSH user certificate
	// for PrivateKey. The server accepts it when it trusts the CA that
	// signed it, so nothing has to be installed on the server per user.
	Certificate string

	// Sudo allows Commands with Sudo=true to be run through "sudo -n". It
	// comes from the credential: a credential for root, or one without
	// sudo rights, leaves it false.
	Sudo bool
	// SudoPassword, when set, answers sudo's password prompt: privileged
	// commands run as "sudo -S" with the password on standard input, so
	// no NOPASSWD rule is needed. It is never part of a command line.
	SudoPassword string

	// HostKeyFingerprint is the pinned "SHA256:..." fingerprint. Empty
	// means trust on first use: the key is accepted and reported through
	// OnNewHostKey so the caller can pin it.
	HostKeyFingerprint string
	// OnNewHostKey is called with the server's fingerprint and the IP
	// address the connection reached when no pin exists. Returning an
	// error rejects the key and aborts the dial.
	OnNewHostKey func(fingerprint, remoteIP string) error

	DialTimeout time.Duration // 0 means DefaultDialTimeout
}

// Client is an open SSH connection. It implements transport.Transport and
// is safe for concurrent use.
type Client struct {
	cfg         Config
	conn        *ssh.Client
	fingerprint string

	sftpMu sync.Mutex
	sftp   *sftp.Client // opened lazily on the first Put
}

var _ transport.Transport = (*Client)(nil)

// Dial connects, verifies the host key and authenticates.
//
// The context bounds the whole dial, including the SSH handshake: the
// x/crypto/ssh handshake itself ignores contexts, so we translate the
// context deadline (and DialTimeout) into a deadline on the TCP socket.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Address == "" {
		return nil, errors.New("ssh: no address")
	}
	if cfg.Username == "" {
		return nil, errors.New("ssh: no username")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}

	auth, err := authMethods(cfg)
	if err != nil {
		return nil, err
	}

	c := &Client{cfg: cfg}
	// The host key callback cannot return a typed error through every
	// layer of the handshake reliably, so we also remember it here and
	// prefer it when the dial fails.
	var hostKeyErr error
	sshCfg := &ssh.ClientConfig{
		User: cfg.Username,
		Auth: auth,
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			fp, err := checkHostKey(key, remoteIP(remote), cfg.HostKeyFingerprint, cfg.OnNewHostKey)
			c.fingerprint = fp
			hostKeyErr = err
			return err
		},
		Timeout: cfg.DialTimeout,
	}

	addr := net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port))
	dctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	var d net.Dialer
	tcp, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh: connect %s: %w", addr, err)
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = tcp.SetDeadline(dl)
	}
	// Abort the handshake promptly if ctx is cancelled (not just on
	// deadline) by closing the socket underneath it.
	stop := context.AfterFunc(dctx, func() { _ = tcp.Close() })

	sc, chans, reqs, err := ssh.NewClientConn(tcp, addr, sshCfg)
	stop()
	if err != nil {
		_ = tcp.Close()
		if hostKeyErr != nil {
			return nil, hostKeyErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("ssh: handshake with %s: %w", addr, ctxErr)
		}
		return nil, fmt.Errorf("ssh: handshake with %s: %w", addr, err)
	}
	// Handshake done: clear the deadline so long-running commands are not
	// cut off by it.
	_ = tcp.SetDeadline(time.Time{})
	c.conn = ssh.NewClient(sc, chans, reqs)
	return c, nil
}

// authMethods turns the configured secrets into SSH auth methods, key
// first because it is the stronger, preferred method.
func authMethods(cfg Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.PrivateKey != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cfg.PrivateKey), []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
		}
		if err != nil {
			// Never include the key in the error.
			return nil, fmt.Errorf("ssh: parse private key: %w", err)
		}
		if cfg.Certificate != "" {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.Certificate))
			if err != nil {
				return nil, fmt.Errorf("ssh: parse certificate: %w", err)
			}
			cert, ok := pub.(*ssh.Certificate)
			if !ok {
				return nil, errors.New("ssh: the certificate is a plain public key, not a signed certificate")
			}
			if signer, err = ssh.NewCertSigner(cert, signer); err != nil {
				return nil, fmt.Errorf("ssh: certificate does not belong to the private key: %w", err)
			}
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		pw := cfg.Password
		methods = append(methods,
			ssh.Password(pw),
			// Answer every keyboard-interactive prompt with the password.
			// This is what servers configured with PAM typically ask for.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	}
	if len(methods) == 0 {
		return nil, errors.New("ssh: no private key or password configured")
	}
	return methods, nil
}

// checkHostKey implements trust on first use. It returns the key's
// fingerprint so the caller can record what was seen even on failure.
// remoteIP returns the IP part of the peer address ("" if unknown).
func remoteIP(a net.Addr) string {
	if a == nil {
		return ""
	}
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.String()
	}
	if h, _, err := net.SplitHostPort(a.String()); err == nil {
		return h
	}
	return a.String()
}

func checkHostKey(key ssh.PublicKey, ip, pinned string, onNew func(fp, ip string) error) (string, error) {
	fp := ssh.FingerprintSHA256(key)
	if pinned == "" {
		if onNew != nil {
			if err := onNew(fp, ip); err != nil {
				return fp, fmt.Errorf("ssh: new host key %s rejected: %w", fp, err)
			}
		}
		return fp, nil
	}
	if fp != pinned {
		return fp, &HostKeyMismatchError{Pinned: pinned, Presented: fp, RemoteIP: ip}
	}
	return fp, nil
}

// Kind reports transport.SSH.
func (c *Client) Kind() transport.Kind { return transport.SSH }

// HostKeyFingerprint returns the SHA256 fingerprint the server presented
// during Dial.
func (c *Client) HostKeyFingerprint() string { return c.fingerprint }

// Close closes the SFTP subsystem (if opened) and the connection.
func (c *Client) Close() error {
	c.sftpMu.Lock()
	if c.sftp != nil {
		_ = c.sftp.Close()
		c.sftp = nil
	}
	c.sftpMu.Unlock()
	return c.conn.Close()
}

// NormalizeFingerprint accepts a SHA256 host key fingerprint as an admin
// is likely to paste it, either bare ("SHA256:abc...") or as a whole line
// of `ssh-keygen -lf` output ("256 SHA256:abc... root@host (ED25519)"),
// and returns the bare form. It rejects anything that is not a
// base64-encoded 32-byte SHA-256 digest, including legacy MD5 ("aa:bb:...")
// fingerprints, which Patchwright never pins.
func NormalizeFingerprint(s string) (string, error) {
	for _, f := range strings.Fields(s) {
		if !strings.HasPrefix(f, "SHA256:") {
			continue
		}
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(f, "SHA256:"), "="))
		if err != nil || len(raw) != sha256.Size {
			return "", fmt.Errorf("ssh: %q is not a SHA256 fingerprint", f)
		}
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(raw), nil
	}
	return "", fmt.Errorf("ssh: no SHA256:... fingerprint in %q (get it with ssh-keygen -lf <host key>.pub)", s)
}
