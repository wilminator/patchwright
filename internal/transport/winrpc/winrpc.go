// Package winrpc implements transport.Transport for Windows over SMB and
// MS-RPC, the protocols Windows file sharing and remote administration
// tools (sc.exe, PsExec, Computer Management) already use. Its point is
// reach: TCP port 445 is open on far more Windows machines than WinRM's
// 5985/5986, which is often switched off or firewalled.
//
// How a command runs (the "PsExec pattern", see exec.go for details):
//
//  1. Patchwright logs on over SMB 3 (TCP 445) with NTLM or Kerberos.
//     Signing and encryption are required: every byte after logon is
//     sealed with AES (negotiate.go checks the server agreed to it).
//  2. It copies the PowerShell script into C:\Windows\Temp through the
//     ADMIN$ share.
//  3. Over the same port it opens the named pipe \pipe\svcctl, which
//     carries MS-SCMR, the RPC interface of the Service Control Manager.
//     It points a temporary service at a cmd.exe command line that runs
//     the script with output redirected to files, and starts it. The
//     command runs as LocalSystem.
//  4. It polls the output files through ADMIN$, streaming new output to
//     the job log, until an exit-code file appears.
//  5. It deletes the files, and the service when the connection closes.
//
// Why not DCOM/WMI (Win32_Process.Create)? WMI needs TCP 135 plus a
// dynamic port from 49152-65535, which firewalls block more often than
// 445, and it cannot return output by itself: wmiexec-style tools read it
// back over SMB anyway. See decision 34 in docs/decisions.md.
//
// The protocol work is done by github.com/oiweiwei/go-msrpc (DCE/RPC,
// SCMR, NTLM, Kerberos) and its SMB 2/3 client fork, all pure Go.
package winrpc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	smb2 "github.com/oiweiwei/go-smb2.fork"

	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/krb"
)

// DefaultPort is SMB over TCP ("direct hosted SMB").
const DefaultPort = 445

// DefaultDialTimeout bounds connecting, logging on, opening ADMIN$ and
// the Service Control Manager in Dial.
const DefaultDialTimeout = 30 * time.Second

// Variables rather than constants so tests can shorten them.
var (
	// startGrace is how long Run waits for the command's output file to
	// appear after starting the service. If it never appears the service
	// could not launch cmd.exe (blocked by policy or EDR, for example),
	// and waiting for the caller's whole timeout would only hide that.
	startGrace = 45 * time.Second
	// Polling interval for output: starts short so quick commands
	// (most of a scan) finish fast, backs off for long ones.
	minPoll = 200 * time.Millisecond
	maxPoll = 2 * time.Second
	// removeRetryDelay separates attempts to delete a file a killed
	// process may still hold open.
	removeRetryDelay = time.Second
)

// ErrShellNotSupported is returned by Run for anything but PowerShell.
var ErrShellNotSupported = errors.New("rpc: only PowerShell commands are supported")

// AuthMethod selects how the SMB session authenticates.
type AuthMethod string

const (
	// AuthNTLM works for local and domain accounts, no setup needed.
	AuthNTLM AuthMethod = ""
	// AuthKerberos is for domain accounts and needs DNS, a synced clock
	// and the server's FQDN (same rules as WinRM, see package krb).
	AuthKerberos AuthMethod = "kerberos"
)

// Config describes how to reach and authenticate to one server.
type Config struct {
	Address string
	Port    int // 0 means 445

	// Username is "DOMAIN\user", "user@domain.example" or a local
	// "user". The account must be a local administrator: creating a
	// service and writing to ADMIN$ both require it.
	Username string
	Password string

	// Auth is AuthNTLM (zero value) or AuthKerberos.
	Auth AuthMethod
	// Kerberos only: Realm overrides the realm taken from Username,
	// Krb5Conf is a krb5.conf path (empty: generate one that uses DNS),
	// SPN overrides the default "cifs/<Address>".
	Realm    string
	Krb5Conf string
	SPN      string

	DialTimeout time.Duration // 0 means DefaultDialTimeout
}

// Client is an open SMB/RPC connection to one server. Safe for
// concurrent use: file operations share the SMB session, and service
// starts are serialized (see smbRemote.start).
type Client struct {
	cfg Config
	r   remote
}

var _ transport.Transport = (*Client)(nil)

// Dial connects, logs on, and proves the account can do what Run needs:
// mount ADMIN$ and open the Service Control Manager with the right to
// create services. Without that probe a non-admin account would only fail
// at the first command, and package connect could not fall back to the
// next transport.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	cfg, err := withDefaults(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	r, err := dialSMB(ctx, cfg)
	if err != nil {
		err = fmt.Errorf("rpc: connect %s:%d: %w", cfg.Address, cfg.Port, err)
		if cfg.Auth == AuthKerberos {
			err = krb.Hint(err, "cifs")
		}
		return nil, hint(err)
	}
	return &Client{cfg: cfg, r: r}, nil
}

func withDefaults(cfg Config) (Config, error) {
	if cfg.Address == "" {
		return cfg, errors.New("rpc: no address")
	}
	if cfg.Username == "" {
		return cfg, errors.New("rpc: no username")
	}
	switch cfg.Auth {
	case AuthNTLM:
	case AuthKerberos:
		cfg.Address = strings.TrimSuffix(cfg.Address, ".")
		if err := krb.CheckHost(cfg.Address); err != nil {
			return cfg, fmt.Errorf("rpc: %w", err)
		}
	default:
		return cfg, fmt.Errorf("rpc: unknown auth method %q", cfg.Auth)
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	return cfg, nil
}

// NTSTATUS codes (MS-ERREF §2.3) that SMB logon and tree connect return
// for the usual setup mistakes.
const (
	statusAccessDenied       = 0xC0000022
	statusLogonFailure       = 0xC000006D
	statusAccountRestriction = 0xC000006E
	statusBadNetworkName     = 0xC00000CC
)

// hint adds advice to the failures people hit when first setting up SMB
// administration.
func hint(err error) error {
	var advice string
	var re *smb2.ResponseError
	if errors.As(err, &re) {
		switch re.Code {
		case statusLogonFailure:
			advice = "wrong user name or password"
		case statusAccountRestriction:
			advice = "the account may not log on over the network (blank password, or a 'Deny access to this computer from the network' policy)"
		case statusAccessDenied:
			advice = "the account is not a local administrator, or it is a local (non-domain) account and UAC remote restrictions apply: set LocalAccountTokenFilterPolicy = 1 (docs/clients/windows-server.md)"
		case statusBadNetworkName:
			advice = "the ADMIN$ share is missing: administrative shares are turned off (AutoShareServer / AutoShareWks = 0)"
		}
	}
	if advice == "" {
		msg := err.Error()
		for _, h := range []struct{ needle, hint string }{
			{"connection refused", "nothing listens on the SMB port: check that the Server service (LanmanServer) runs and the firewall allows TCP 445 (File and Printer Sharing)"},
			{"i/o timeout", "no answer on the SMB port: a firewall is probably dropping TCP 445"},
			{"ERROR_ACCESS_DENIED", "the account may not manage services: it must be a local administrator"},
			{errNoSMB3.Error(), "Patchwright requires SMB 3 with encryption (Windows Server 2012 / Windows 8 or later); check that SMB encryption is not disabled on the server"},
		} {
			if strings.Contains(msg, h.needle) {
				advice = h.hint
				break
			}
		}
	}
	if advice == "" {
		return err
	}
	return fmt.Errorf("%w (hint: %s)", err, advice)
}

// Kind reports transport.RPC.
func (c *Client) Kind() transport.Kind { return transport.RPC }

// Close deletes the temporary service and logs off.
func (c *Client) Close() error { return c.r.close() }

// newID returns a random identifier for temporary file and service names,
// so concurrent jobs (even from several Patchwright servers) never collide.
func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
