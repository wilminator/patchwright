// Package connect turns a server record plus its credential into an open
// transport.Transport. It is the one place that knows how model types map
// onto SSH, WinRM and RPC configuration, and it implements the per-server
// ordered fallback list from docs/architecture.md §3 (e.g. [ssh, winrm]).
package connect

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/ssh"
	"github.com/wilminator/patchwright/internal/transport/winrm"
	"github.com/wilminator/patchwright/internal/transport/winrpc"
)

// ErrAgentTransport is returned when the next transport in a server's list
// is "agent". This package cannot open agent connections: those are
// tunnels the agent opened to the gateway, so the caller must ask the
// gateway for the server's session instead. If the agent is unavailable
// the caller can continue with DialDirect, which skips agent entries.
// Test with errors.Is; earlier failed attempts are joined in the same
// error.
var ErrAgentTransport = errors.New("connect: server uses the agent transport")

// ErrNoCredential means a direct transport was needed but the server has
// no credential assigned.
var ErrNoCredential = errors.New("connect: server has no credential")

// KerberosConfig is the krb5.conf path used by winrm_kerberos
// credentials (PATCHWRIGHT_KRB5_CONF), over WinRM and RPC alike. Empty
// means the transport generates one that finds domain controllers through
// DNS. Set once at
// startup, before any job runs.
var KerberosConfig string

// Dialers, replaceable in tests so the selection logic can be checked
// without real servers.
var (
	dialSSH = func(ctx context.Context, cfg ssh.Config) (transport.Transport, error) {
		c, err := ssh.Dial(ctx, cfg)
		if err != nil {
			return nil, err // avoid returning a typed nil inside the interface
		}
		return c, nil
	}
	dialWinRM = func(ctx context.Context, cfg winrm.Config) (transport.Transport, error) {
		c, err := winrm.Dial(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	dialRPC = func(ctx context.Context, cfg winrpc.Config) (transport.Transport, error) {
		c, err := winrpc.Dial(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
)

// Dial tries srv.Transports in order and returns the first transport that
// connects and authenticates.
//
//   - "agent" stops the search with ErrAgentTransport (see its doc).
//   - An SSH host key mismatch also stops the search, without trying the
//     remaining transports: the server may be impersonated, and decision
//     10 says a mismatch fails the job rather than being worked around.
//   - Any other failure is recorded and the next transport is tried. If
//     all fail, the returned error lists every attempt, e.g.
//     "connect web1: ssh: ...: connection refused\nwinrm: ...: 401".
//     A Windows server listing [winrm, rpc] thus uses WinRM where it is
//     enabled and falls back to SMB/RPC where it is not.
//
// When srv.Transports is empty the transport is inferred from the
// credential kind (ssh_* -> ssh, winrm_* -> winrm).
//
// onNewHostKey is called when SSH sees a server with no pinned host key
// fingerprint, so the caller can store it (trust on first use).
func Dial(ctx context.Context, srv model.Server, cred *model.Credential, secret model.Secret, onNewHostKey func(fp, ip string) error) (transport.Transport, error) {
	return dial(ctx, srv, cred, secret, onNewHostKey, false)
}

// DialDirect is Dial but skips "agent" entries. Use it as the fallback
// when the gateway reports that the server's agent is not connected.
func DialDirect(ctx context.Context, srv model.Server, cred *model.Credential, secret model.Secret, onNewHostKey func(fp, ip string) error) (transport.Transport, error) {
	return dial(ctx, srv, cred, secret, onNewHostKey, true)
}

func dial(ctx context.Context, srv model.Server, cred *model.Credential, secret model.Secret, onNewHostKey func(fp, ip string) error, skipAgent bool) (transport.Transport, error) {
	kinds := transportOrder(srv, cred)
	if len(kinds) == 0 {
		return nil, fmt.Errorf("connect %s: no transports configured and none can be inferred", srv.Name)
	}

	var attempts []error
	fail := func() error {
		return fmt.Errorf("connect %s: %w", srv.Name, errors.Join(attempts...))
	}
	firstDirect := true
	for _, k := range kinds {
		if err := ctx.Err(); err != nil {
			attempts = append(attempts, err)
			return nil, fail()
		}
		switch k {
		case transport.Agent:
			if skipAgent {
				continue
			}
			attempts = append(attempts, ErrAgentTransport)
			return nil, fail()

		case transport.SSH:
			port := portFor(srv, firstDirect)
			firstDirect = false
			cfg, err := sshConfig(srv, cred, secret, port, onNewHostKey)
			if err == nil {
				var t transport.Transport
				if t, err = dialSSH(ctx, cfg); err == nil {
					return t, nil
				}
			}
			attempts = append(attempts, fmt.Errorf("ssh: %w", err))
			if errors.Is(err, ssh.ErrHostKeyMismatch) {
				return nil, fail()
			}

		case transport.WinRM:
			port := portFor(srv, firstDirect)
			firstDirect = false
			cfg, err := winrmConfig(srv, cred, secret, port)
			if err == nil {
				var t transport.Transport
				if t, err = dialWinRM(ctx, cfg); err == nil {
					return t, nil
				}
			}
			attempts = append(attempts, fmt.Errorf("winrm: %w", err))

		case transport.RPC:
			port := portFor(srv, firstDirect)
			firstDirect = false
			cfg, err := rpcConfig(srv, cred, secret, port)
			if err == nil {
				var t transport.Transport
				if t, err = dialRPC(ctx, cfg); err == nil {
					return t, nil
				}
			}
			attempts = append(attempts, fmt.Errorf("rpc: %w", err))

		default:
			attempts = append(attempts, fmt.Errorf("unknown transport %q", k))
		}
	}
	if len(attempts) == 0 {
		// Only agent entries, all skipped by DialDirect.
		attempts = append(attempts, errors.New("no direct transport configured"))
	}
	return nil, fail()
}

// transportOrder returns the configured order, or one inferred from the
// credential kind when the list is empty (servers created before a
// transport was chosen).
func transportOrder(srv model.Server, cred *model.Credential) []transport.Kind {
	if len(srv.Transports) > 0 {
		out := make([]transport.Kind, len(srv.Transports))
		for i, s := range srv.Transports {
			out[i] = transport.Kind(s)
		}
		return out
	}
	if cred == nil {
		return nil
	}
	switch cred.Kind {
	case model.CredSSHKey, model.CredSSHPassword, model.CredSSHCert:
		return []transport.Kind{transport.SSH}
	case model.CredWinRMPassword, model.CredWinRMKerberos:
		return []transport.Kind{transport.WinRM}
	}
	return nil
}

// portFor applies srv.Port only to the first direct transport in the
// list. The model has a single port field, and using e.g. a custom SSH
// port for the WinRM fallback would always be wrong; fallbacks use their
// protocol's default port.
func portFor(srv model.Server, first bool) int {
	if first {
		return srv.Port
	}
	return 0
}

// sshUsername drops the ".\" of a Windows local-account name: WinRM and SMB
// read ".\user" as "this computer's user", but Windows OpenSSH refuses it
// (Permission denied) and takes the bare name, which it resolves to the local
// account first.
func sshUsername(u string) string {
	return strings.TrimPrefix(u, `.\`)
}

// sshLogin is the name to sign in with over SSH: the credential's SSH login
// name when it has one, else its username.
func sshLogin(c *model.Credential) string {
	if c.SSHUsername != "" {
		return c.SSHUsername
	}
	return c.Username
}

// sshConfig maps a credential to SSH settings.
//
// winrm_password and winrm_kerberos credentials are accepted too: Windows
// OpenSSH authenticates with the same Windows account and password, so a
// Windows server listing [ssh, winrm] needs only one credential. (SSH logs
// in with the password here; the Kerberos part applies to WinRM only.)
func sshConfig(srv model.Server, cred *model.Credential, secret model.Secret, port int, onNewHostKey func(fp, ip string) error) (ssh.Config, error) {
	if cred == nil {
		return ssh.Config{}, ErrNoCredential
	}
	cfg := ssh.Config{
		Address:            srv.Address,
		Port:               port,
		Username:           sshUsername(sshLogin(cred)),
		Sudo:               cred.Sudo,
		HostKeyFingerprint: srv.HostKeyFingerprint,
		OnNewHostKey:       onNewHostKey,
	}
	switch cred.Kind {
	case model.CredSSHKey:
		if secret.PrivateKey == "" {
			return ssh.Config{}, fmt.Errorf("credential %q has no private key", cred.Name)
		}
		cfg.PrivateKey = secret.PrivateKey
		cfg.Passphrase = secret.Passphrase
	case model.CredSSHCert:
		// The caller signs a certificate for this connection (see
		// jobs.Config.CertIssuer) and puts it in the secret.
		if secret.PrivateKey == "" || secret.Certificate == "" {
			return ssh.Config{}, fmt.Errorf("credential %q: no certificate was issued (is the SSH certificate authority available?)", cred.Name)
		}
		cfg.PrivateKey = secret.PrivateKey
		cfg.Certificate = secret.Certificate
	case model.CredSSHPassword, model.CredWinRMPassword, model.CredWinRMKerberos:
		if secret.Password == "" {
			return ssh.Config{}, fmt.Errorf("credential %q has no password", cred.Name)
		}
		cfg.Password = secret.Password
	default:
		return ssh.Config{}, fmt.Errorf("credential kind %q cannot be used for ssh", cred.Kind)
	}
	if cred.Sudo && cred.SudoPassword {
		// Answer sudo's prompt: the login's own password, or for a key or
		// certificate login the separate sudo password.
		cfg.SudoPassword = secret.SudoPassword
		if cfg.SudoPassword == "" {
			cfg.SudoPassword = secret.Password
		}
		if cfg.SudoPassword == "" {
			return ssh.Config{}, fmt.Errorf("credential %q uses a sudo password, but none is stored", cred.Name)
		}
	}
	return cfg, nil
}

// winrmConfig maps a credential to WinRM settings. NTLM and Kerberos both
// need a password, so key credentials are rejected; an ssh_password
// credential is accepted (as NTLM) for the same reason winrm_password is
// accepted by SSH. Only winrm_kerberos selects Kerberos: a Kerberos
// failure is reported, never silently retried with NTLM, because falling
// back would undo the point of choosing Kerberos.
func winrmConfig(srv model.Server, cred *model.Credential, secret model.Secret, port int) (winrm.Config, error) {
	if cred == nil {
		return winrm.Config{}, ErrNoCredential
	}
	switch cred.Kind {
	case model.CredWinRMPassword, model.CredSSHPassword, model.CredWinRMKerberos:
	default:
		return winrm.Config{}, fmt.Errorf("credential kind %q cannot be used for winrm", cred.Kind)
	}
	if secret.Password == "" {
		return winrm.Config{}, fmt.Errorf("credential %q has no password", cred.Name)
	}
	cfg := winrm.Config{
		Address:  srv.Address,
		Port:     port,
		UseHTTP:  !srv.WinRMHTTPS,
		Insecure: srv.WinRMInsecure,
		Username: cred.Username,
		Password: secret.Password,
	}
	if cred.Kind == model.CredWinRMKerberos {
		cfg.Auth = winrm.AuthKerberos
		cfg.Krb5Conf = KerberosConfig
	}
	return cfg, nil
}

// rpcConfig maps a credential to RPC (SMB + Service Control Manager)
// settings. It accepts the same password credentials as WinRM: both log on
// with a Windows account, so one credential serves a server listing
// [winrm, rpc]. winrm_kerberos selects Kerberos (SPN cifs/<address>),
// with no silent NTLM fallback, as for WinRM.
func rpcConfig(srv model.Server, cred *model.Credential, secret model.Secret, port int) (winrpc.Config, error) {
	if cred == nil {
		return winrpc.Config{}, ErrNoCredential
	}
	switch cred.Kind {
	case model.CredWinRMPassword, model.CredSSHPassword, model.CredWinRMKerberos:
	default:
		return winrpc.Config{}, fmt.Errorf("credential kind %q cannot be used for rpc", cred.Kind)
	}
	if secret.Password == "" {
		return winrpc.Config{}, fmt.Errorf("credential %q has no password", cred.Name)
	}
	cfg := winrpc.Config{
		Address:  srv.Address,
		Port:     port,
		Username: cred.Username,
		Password: secret.Password,
	}
	if cred.Kind == model.CredWinRMKerberos {
		cfg.Auth = winrpc.AuthKerberos
		cfg.Krb5Conf = KerberosConfig
	}
	return cfg, nil
}
