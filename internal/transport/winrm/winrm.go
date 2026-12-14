// Package winrm implements transport.Transport over WinRM (WS-Management),
// the remote management protocol built into every Windows Server.
//
// By default we authenticate with NTLM, which works for both local
// accounts and domain accounts without joining Patchwright to the domain.
// Domain accounts can use Kerberos instead (Config.Auth, see kerberos.go).
// Over HTTP, NTLM sealing or Kerberos message encryption still encrypts
// the payload; HTTPS (the default) adds server authentication through the
// certificate.
//
// WinRM has no file transfer, so Put sends the file as base64 text to the
// standard input of a command (see put.go).
package winrm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/masterzen/winrm"

	"github.com/wilminator/patchwright/internal/transport"
)

// Default ports, used when Config.Port is zero.
const (
	DefaultHTTPSPort = 5986
	DefaultHTTPPort  = 5985
)

const (
	// DefaultDialTimeout bounds the connectivity/authentication probe in
	// Dial when Config.DialTimeout is zero.
	DefaultDialTimeout = 30 * time.Second
	// DefaultOperationTimeout is how long the server holds one "receive
	// output" request open before answering "nothing yet". It is not a
	// limit on how long a command may run: the library simply asks again.
	DefaultOperationTimeout = 60 * time.Second
)

// ErrShellNotSupported is returned by Run for anything but PowerShell.
// Only Windows speaks WinRM, so a POSIX script sent here is a driver bug.
var ErrShellNotSupported = errors.New("winrm: only PowerShell commands are supported")

// Config describes how to reach and authenticate to one server.
type Config struct {
	Address string
	Port    int // 0 means 5986 (HTTPS) or 5985 (HTTP)

	// UseHTTP selects plain HTTP on 5985. The zero value means HTTPS, so
	// a forgotten field fails safe (decision 11 in docs/decisions.md).
	UseHTTP bool
	// Insecure skips TLS certificate verification. WinRM listeners often
	// use self-signed certificates in labs; never use this in production.
	Insecure bool
	// CACert is an optional PEM bundle used to verify the server's
	// certificate instead of the system roots (e.g. an internal CA).
	CACert []byte

	// Username is "DOMAIN\user", "user@domain.example" or a local "user".
	// Kerberos needs the DNS domain: "user@corp.example.com".
	Username string
	Password string

	// Auth is AuthNTLM (zero value) or AuthKerberos.
	Auth AuthMethod
	// Kerberos only. Realm overrides the realm taken from Username.
	// Krb5Conf is the path of a krb5.conf; empty means generate one that
	// finds domain controllers through DNS. SPN overrides the default
	// "HTTP/<Address>" (needed when Address is an alias).
	Realm    string
	Krb5Conf string
	SPN      string

	DialTimeout      time.Duration // 0 means DefaultDialTimeout
	OperationTimeout time.Duration // 0 means DefaultOperationTimeout
}

// remote is the small part of the WinRM library we use. Tests substitute a
// fake, because there is no Windows server in CI.
type remote interface {
	// run executes one cmd.exe command line in a fresh WinRM shell.
	run(ctx context.Context, line string, stdout, stderr io.Writer) (int, error)
	// runInput does the same and feeds the command standard input: what
	// next returns, call by call, until io.EOF (see input.go).
	runInput(ctx context.Context, line string, next func() ([]byte, error), stdout, stderr io.Writer) (int, error)
}

// Client is a WinRM connection to one server. WinRM is HTTP based, so
// there is no long-lived socket: "connected" means the endpoint and
// credentials were verified by Dial. Client is safe for concurrent use.
type Client struct {
	cfg Config
	r   remote
}

var _ transport.Transport = (*Client)(nil)

// Dial builds a client and verifies that the server answers and accepts
// the credentials by running a trivial command. Without that probe a wrong
// password would only show up at the first real command, and the
// transport fallback in package connect could not move on to the next
// transport.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	cfg, err := withDefaults(cfg)
	if err != nil {
		return nil, err
	}
	endpoint := &winrm.Endpoint{
		Host:     cfg.Address,
		Port:     cfg.Port,
		HTTPS:    !cfg.UseHTTP,
		Insecure: cfg.Insecure,
		CACert:   cfg.CACert,
		// Response-header timeout: must exceed the operation timeout,
		// because the server deliberately waits that long before
		// answering an idle "receive" request.
		Timeout: cfg.OperationTimeout + 30*time.Second,
	}
	params := winrm.NewParameters(isoDuration(cfg.OperationTimeout), "en-US", 153600)
	decorator, err := transportFor(cfg)
	if err != nil {
		return nil, err
	}
	var tr winrm.Transporter
	params.TransportDecorator = func() winrm.Transporter {
		tr = decorator()
		return tr
	}
	wc, err := winrm.NewClientWithParameters(endpoint, cfg.Username, cfg.Password, params)
	if err != nil {
		return nil, fmt.Errorf("winrm: %w", err)
	}
	c := &Client{cfg: cfg, r: libRemote{c: wc, tr: tr, ep: endpoint, logf: transport.Notices(ctx)}}
	if err := c.probe(ctx); err != nil {
		if cfg.Auth == AuthKerberos {
			err = kerberosHint(err)
		}
		return nil, err
	}
	return c, nil
}

// transportFor picks the WinRM library's authentication transport.
func transportFor(cfg Config) (func() winrm.Transporter, error) {
	switch cfg.Auth {
	case AuthNTLM:
		return func() winrm.Transporter { return &winrm.ClientNTLM{} }, nil
	case AuthKerberos:
		kc, err := kerberosClient(cfg)
		if err != nil {
			return nil, err
		}
		return func() winrm.Transporter { return kc }, nil
	default:
		return nil, fmt.Errorf("winrm: unknown auth method %q", cfg.Auth)
	}
}

// kerberosClient builds the library's Kerberos transport. Over HTTP it
// turns on message encryption, so plain-HTTP Kerberos is as private as
// plain-HTTP NTLM (whose sealing the library always does); over HTTPS TLS
// already encrypts and a second layer would only cost CPU.
func kerberosClient(cfg Config) (*winrm.ClientKerberos, error) {
	if err := checkKerberosHost(cfg.Address); err != nil {
		return nil, err
	}
	user, realm, err := kerberosPrincipal(cfg.Username, cfg.Realm)
	if err != nil {
		return nil, err
	}
	conf, err := krb5ConfPath(cfg.Krb5Conf, realm)
	if err != nil {
		return nil, err
	}
	spn := cfg.SPN
	if spn == "" {
		spn = spnFor(cfg.Address)
	}
	proto := "https"
	if cfg.UseHTTP {
		proto = "http"
	}
	return &winrm.ClientKerberos{
		Username:          user,
		Password:          cfg.Password,
		Realm:             realm,
		Hostname:          cfg.Address,
		Port:              cfg.Port,
		Proto:             proto,
		KrbConf:           conf,
		SPN:               spn,
		MessageEncryption: cfg.UseHTTP,
	}, nil
}

func withDefaults(cfg Config) (Config, error) {
	if cfg.Address == "" {
		return cfg, errors.New("winrm: no address")
	}
	if cfg.Username == "" {
		return cfg, errors.New("winrm: no username")
	}
	if cfg.Auth == AuthKerberos {
		// Kerberos is picky about names: "Server1.Corp.Example.com." and
		// "server1.corp.example.com" are the same host but a trailing dot
		// produces an SPN that does not exist.
		cfg.Address = strings.TrimSuffix(cfg.Address, ".")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultHTTPSPort
		if cfg.UseHTTP {
			cfg.Port = DefaultHTTPPort
		}
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.OperationTimeout == 0 {
		cfg.OperationTimeout = DefaultOperationTimeout
	}
	return cfg, nil
}

// isoDuration formats d as the ISO 8601 duration WS-Management expects,
// e.g. 60s -> "PT60S".
func isoDuration(d time.Duration) string {
	return fmt.Sprintf("PT%dS", int(d.Seconds()))
}

// probe runs "echo" through cmd.exe: the cheapest command that proves
// HTTP(S), authentication and shell creation all work.
func (c *Client) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()
	// The library's shell creation ignores contexts, so run the probe in a
	// goroutine and stop waiting when ctx ends.
	type result struct {
		code int
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		code, err := c.r.run(ctx, "echo patchwright", io.Discard, io.Discard)
		ch <- result{code, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return fmt.Errorf("winrm: connect %s:%d: %w", c.cfg.Address, c.cfg.Port, res.err)
		}
		if res.code != 0 {
			return fmt.Errorf("winrm: connect %s:%d: probe exited %d", c.cfg.Address, c.cfg.Port, res.code)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("winrm: connect %s:%d: %w", c.cfg.Address, c.cfg.Port, ctx.Err())
	}
}

// Kind reports transport.WinRM.
func (c *Client) Kind() transport.Kind { return transport.WinRM }

// Close releases nothing today (each command uses its own shell, closed
// when it ends) but is part of the Transport contract.
func (c *Client) Close() error { return nil }

// Run executes a PowerShell script.
//
// Like the SSH transport, a non-zero exit code is reported in the Result,
// not as an error. Scripts whose encoded command line would exceed
// cmd.exe's limit are uploaded as a temporary .ps1 in the user's profile
// directory (the WinRM shell's working directory) and run with -File.
func (c *Client) Run(ctx context.Context, cmd transport.Command) (transport.Result, error) {
	if cmd.Shell != transport.PowerShell {
		return transport.Result{}, fmt.Errorf("%w (got %q)", ErrShellNotSupported, cmd.Shell)
	}
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	script := transport.PreparePowerShell(cmd.Script)
	line := transport.PowerShellCommandLine(script)
	if !transport.FitsCommandLine(line) {
		name := tempName(".ps1")
		if err := c.Put(ctx, name, bytes.NewReader(transport.PowerShellFileBytes(script)), 0); err != nil {
			return transport.Result{}, fmt.Errorf("winrm: upload long PowerShell script: %w", err)
		}
		defer c.removeQuietly(name)
		line = transport.PowerShellFileCommandLine(name)
	}
	return c.exec(ctx, line, cmd.Stdout, cmd.Stderr)
}

// exec runs a cmd.exe command line in a fresh shell and collects output.
func (c *Client) exec(ctx context.Context, line string, stdout, stderr io.Writer) (transport.Result, error) {
	if err := ctx.Err(); err != nil {
		return transport.Result{}, fmt.Errorf("winrm: %w", err)
	}
	var outBuf, errBuf bytes.Buffer
	code, err := c.r.run(ctx, line, &teeWriter{buf: &outBuf, w: stdout}, &teeWriter{buf: &errBuf, w: stderr})
	res := transport.Result{ExitCode: code, Stdout: outBuf.Bytes(), Stderr: errBuf.Bytes()}
	if ctxErr := ctx.Err(); ctxErr != nil {
		// The library stops the remote command when ctx ends, but may
		// report that as a generic error or none at all.
		res.ExitCode = -1
		return res, fmt.Errorf("winrm: command aborted: %w", ctxErr)
	}
	if err != nil {
		res.ExitCode = -1
		return res, fmt.Errorf("winrm: %w", err)
	}
	return res, nil
}

// removeQuietly deletes a temporary file, ignoring failures.
func (c *Client) removeQuietly(path string) {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
	defer cancel()
	_, _ = c.r.run(ctx, `del /f /q "`+path+`"`, io.Discard, io.Discard)
}

// libRemote adapts *winrm.Client to the remote interface.
type libRemote struct {
	c    *winrm.Client
	tr   winrm.Transporter // the one c uses; the library does not expose it
	ep   *winrm.Endpoint
	logf func(format string, args ...any) // nil means the caller's context decides
}

// notices is where retries are reported, with the server's name added.
func (l libRemote) notices(ctx context.Context) func(format string, args ...any) {
	logf := l.logf
	if logf == nil {
		logf = transport.Notices(ctx)
	}
	return func(format string, args ...any) {
		logf("%s: "+format, append([]any{l.ep.Host}, args...)...)
	}
}

// run does what the library's RunWithContext does, in two steps: only the
// start (open a shell, start the command) may be tried again. A failure
// after that must not be, because the command may have run.
func (l libRemote) run(ctx context.Context, line string, stdout, stderr io.Writer) (int, error) {
	var shell *winrm.Shell
	var cmd *winrm.Command
	err := retryStart(ctx, l.notices(ctx), func() error {
		s, err := l.c.CreateShell()
		if err != nil {
			return withFault(err)
		}
		started, err := s.ExecuteWithContext(ctx, line)
		if err != nil {
			_ = s.Close()
			return withFault(err)
		}
		shell, cmd = s, started
		return nil
	})
	if err != nil {
		return 1, err
	}
	defer func() { _ = shell.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stdout, cmd.Stdout)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stderr, cmd.Stderr)
	}()
	cmd.Wait()
	wg.Wait()
	_ = cmd.Close()
	return cmd.ExitCode(), cmd.Error()
}

// teeWriter captures output and also streams it to an optional writer,
// ignoring the stream's errors so a broken job log cannot abort a command.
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
