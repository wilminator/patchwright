package winrpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strconv"
	"sync"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/scmr/svcctl/v2"
	msmb2 "github.com/oiweiwei/go-msrpc/smb2"
	"github.com/oiweiwei/go-msrpc/ssp"
	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
	"github.com/oiweiwei/go-msrpc/ssp/krb5"
	smb2 "github.com/oiweiwei/go-smb2.fork"

	// Registered for their side effect: RPC errors then carry Windows'
	// names (ERROR_ACCESS_DENIED) instead of bare numbers.
	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/ntstatus"
	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/win32"

	"github.com/wilminator/patchwright/internal/transport/krb"
)

// Service Control Manager constants (MS-SCMR §2.2, §3.1.4).
const (
	scManagerConnect       = 0x0001
	scManagerCreateService = 0x0002
	serviceAllAccess       = 0x000F01FF
	serviceWin32OwnProcess = 0x00000010
	serviceDemandStart     = 0x00000003
	serviceErrorIgnore     = 0x00000000
	serviceNoChange        = 0xFFFFFFFF

	errServiceRequestTimeout = 1053 // "did not respond in a timely fashion": expected, see commandLine
	errServiceExists         = 1073
)

// smbRemote is the real remote: one SMB session for files, and a second
// SMB connection carrying the \pipe\svcctl RPC channel (the RPC library
// manages that one itself). Both use the same credential.
type smbRemote struct {
	sess   *smb2.Session
	conn   net.Conn
	shares sync.Map // share name -> *smb2.Share, mounted on first use
	host   string

	mu      sync.Mutex // serializes service changes and starts
	rpc     dcerpc.Conn
	scm     svcctl.SvcctlClient
	manager *svcctl.Handle
	svcName string
	svc     *svcctl.Handle // created on first start, deleted by close
}

// securityOptions builds the per-connection authentication settings.
// Credentials are attached to this connection only (never to go-msrpc's
// process-wide credential store), so jobs for different servers and
// accounts cannot see each other's passwords.
func securityOptions(cfg Config) ([]gssapi.ContextOption, error) {
	switch cfg.Auth {
	case AuthKerberos:
		user, realm, err := krb.Principal(cfg.Username, cfg.Realm)
		if err != nil {
			return nil, fmt.Errorf("rpc: %w", err)
		}
		path, err := krb.ConfPath(cfg.Krb5Conf, realm)
		if err != nil {
			return nil, fmt.Errorf("rpc: %w", err)
		}
		conf, err := krb5.LoadKRB5Conf(path)
		if err != nil {
			return nil, fmt.Errorf("rpc: krb5.conf: %w", err)
		}
		spn := cfg.SPN
		if spn == "" {
			// Every domain computer has HOST/<fqdn>, and AD maps cifs/
			// onto HOST/ by default, so no setspn is needed.
			spn = "cifs/" + cfg.Address
		}
		return []gssapi.ContextOption{
			gssapi.WithCredential(credential.NewFromPassword(realm+`\`+user, cfg.Password)),
			gssapi.WithMechanismFactory(ssp.SPNEGO),
			gssapi.WithMechanismFactory(ssp.KRB5, &krb5.Config{
				KRB5Config:         conf,
				DCEStyle:           true,
				DisablePAFXFAST:    true,
				AnyServiceClassSPN: true,
			}),
			gssapi.WithTargetName(spn),
		}, nil
	default:
		return []gssapi.ContextOption{
			gssapi.WithCredential(credential.NewFromPassword(cfg.Username, cfg.Password)),
			gssapi.WithMechanismFactory(ssp.SPNEGO),
			gssapi.WithMechanismFactory(ssp.NTLM),
		}, nil
	}
}

// newDialer returns an SMB dialer that requires signing and asks for
// encryption. Each connection needs its own: the dialer holds the
// authentication state of one logon.
func newDialer(sec []gssapi.ContextOption) *smb2.Dialer {
	return msmb2.NewDialer(msmb2.WithSign(), msmb2.WithSeal(), msmb2.WithSecurity(sec...))
}

// guardedDialer opens TCP connections wrapped in negotiateGuard and
// remembers them, so the RPC library's own SMB connection can be checked
// for encryption too.
type guardedDialer struct {
	mu     sync.Mutex
	guards []*negotiateGuard
}

func (d *guardedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	g := &negotiateGuard{Conn: c}
	d.mu.Lock()
	d.guards = append(d.guards, g)
	d.mu.Unlock()
	return g, nil
}

func (d *guardedDialer) check() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.guards) == 0 {
		return errNoSMB3
	}
	for _, g := range d.guards {
		if err := g.check(); err != nil {
			return err
		}
	}
	return nil
}

func dialSMB(ctx context.Context, cfg Config) (_ *smbRemote, err error) {
	sec, err := securityOptions(cfg)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port))
	files := &guardedDialer{}
	conn, err := files.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	sess, err := newDialer(sec).DialContext(ctx, conn)
	if err != nil {
		_ = conn.Close()
		if gerr := files.check(); gerr != nil {
			return nil, gerr
		}
		return nil, fmt.Errorf("smb logon: %w", err)
	}
	r := &smbRemote{sess: sess, conn: conn, host: cfg.Address, svcName: "PatchwrightRPC-" + newID()}
	defer func() {
		if err != nil {
			_ = r.close()
		}
	}()
	if err := files.check(); err != nil {
		return nil, err
	}
	// Mounting ADMIN$ proves the account is an administrator here.
	if _, err := r.share(ctx, "ADMIN$"); err != nil {
		return nil, fmt.Errorf(`open \\%s\ADMIN$: %w`, cfg.Address, err)
	}

	// The svcctl pipe. The SMB layer underneath already signs and
	// encrypts, which is how Windows' own sc.exe talks to remote
	// servers, so the RPC layer adds no second authentication.
	//
	// The RPC connection outlives Dial, and go-msrpc ties its
	// connection's reader to the context it was opened with, so it gets
	// a context that is never cancelled; WithTimeout bounds the connect.
	pipes := &guardedDialer{}
	rctx := gssapi.NewSecurityContext(context.WithoutCancel(ctx), sec...)
	r.rpc, err = dcerpc.Dial(rctx, "ncacn_np:"+cfg.Address+"[svcctl]",
		dcerpc.WithSMBDialer(newDialer(sec)),
		dcerpc.WithSMBPort(cfg.Port),
		dcerpc.WithDialer(pipes),
		dcerpc.WithTimeout(cfg.DialTimeout))
	if err != nil {
		return nil, fmt.Errorf("open svcctl pipe: %w", err)
	}
	r.scm, err = svcctl.NewSvcctlClient(rctx, r.rpc, dcerpc.WithInsecure())
	if err != nil {
		if gerr := pipes.check(); gerr != nil {
			return nil, gerr
		}
		return nil, fmt.Errorf("bind svcctl: %w", err)
	}
	if err := pipes.check(); err != nil {
		return nil, err
	}
	// Asking for "create service" right away surfaces a missing
	// administrator right now rather than at the first command.
	resp, err := r.scm.OpenSCMW(ctx, &svcctl.OpenSCMWRequest{
		MachineName:   cfg.Address,
		DesiredAccess: scManagerConnect | scManagerCreateService,
	})
	if err != nil {
		return nil, fmt.Errorf("open service control manager: %w", err)
	}
	r.manager = resp.SCM
	return r, nil
}

// share returns a mounted share, mounting it on first use.
func (r *smbRemote) share(ctx context.Context, name string) (*smb2.Share, error) {
	if s, ok := r.shares.Load(name); ok {
		return s.(*smb2.Share).WithContext(ctx), nil
	}
	s, err := r.sess.WithContext(ctx).Mount(`\\` + r.host + `\` + name)
	if err != nil {
		return nil, err
	}
	if prev, loaded := r.shares.LoadOrStore(name, s); loaded {
		_ = s.Umount() // another goroutine won the race
		s = prev.(*smb2.Share)
	}
	return s.WithContext(ctx), nil
}

func (r *smbRemote) writeFile(ctx context.Context, p winPath, src io.Reader) error {
	s, err := r.share(ctx, p.share)
	if err != nil {
		return err
	}
	// 0o644: go-smb2 marks the file read-only when the owner write bit is
	// clear, which would make it impossible to delete later.
	f, err := s.OpenFile(p.rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (r *smbRemote) readFrom(ctx context.Context, p winPath, off int64) ([]byte, error) {
	s, err := r.share(ctx, p.share)
	if err != nil {
		return nil, err
	}
	// Opened with read+write sharing, so this works while cmd.exe still
	// has the file open for writing.
	f, err := s.Open(p.rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fs.ErrNotExist
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func (r *smbRemote) remove(ctx context.Context, p winPath) error {
	s, err := r.share(ctx, p.share)
	if err != nil {
		return err
	}
	if err := s.Remove(p.rel); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// start points the connection's service at cmdline and starts it.
//
// The service is created on the first command and reused (only its
// binary path changes) until close deletes it, so a job with many
// commands adds one "service installed" event (7045) to the System log,
// not one per command.
func (r *smbRemote) start(ctx context.Context, cmdline string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.svc == nil {
		resp, err := r.scm.CreateServiceW(ctx, &svcctl.CreateServiceWRequest{
			ServiceManager: r.manager,
			ServiceName:    r.svcName,
			DisplayName:    "Patchwright remote command",
			DesiredAccess:  serviceAllAccess,
			ServiceType:    serviceWin32OwnProcess,
			StartType:      serviceDemandStart,
			ErrorControl:   serviceErrorIgnore,
			BinaryPathName: cmdline,
		})
		if err != nil {
			return fmt.Errorf("create service %s: %w", r.svcName, err)
		}
		r.svc = resp.Service
	} else {
		_, err := r.scm.ChangeServiceConfigW(ctx, &svcctl.ChangeServiceConfigWRequest{
			Service:        r.svc,
			ServiceType:    serviceNoChange,
			StartType:      serviceNoChange,
			ErrorControl:   serviceNoChange,
			BinaryPathName: cmdline,
		})
		if err != nil {
			return fmt.Errorf("configure service %s: %w", r.svcName, err)
		}
	}
	resp, err := r.scm.StartServiceW(ctx, &svcctl.StartServiceWRequest{Service: r.svc})
	if err != nil && (resp == nil || resp.Return != errServiceRequestTimeout) {
		return fmt.Errorf("start service %s: %w", r.svcName, err)
	}
	return nil
}

// close deletes the service and disconnects. Deleting is best effort:
// if Patchwright dies first, the service stays registered but inert (it
// runs only when started); docs/clients/windows-server.md shows how to
// remove leftovers.
func (r *smbRemote) close() error {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultDialTimeout)
	defer cancel()
	var errs []error
	r.mu.Lock()
	if r.scm != nil {
		if r.svc != nil {
			if _, err := r.scm.DeleteService(ctx, &svcctl.DeleteServiceRequest{Service: r.svc}); err != nil {
				errs = append(errs, fmt.Errorf("delete service %s: %w", r.svcName, err))
			}
			_, _ = r.scm.CloseService(ctx, &svcctl.CloseServiceRequest{ServiceObject: r.svc})
			r.svc = nil
		}
		if r.manager != nil {
			_, _ = r.scm.CloseService(ctx, &svcctl.CloseServiceRequest{ServiceObject: r.manager})
			r.manager = nil
		}
	}
	if r.rpc != nil {
		_ = r.rpc.Close(ctx)
		r.rpc = nil
	}
	r.mu.Unlock()
	r.shares.Range(func(k, v any) bool {
		_ = v.(*smb2.Share).Umount()
		r.shares.Delete(k)
		return true
	})
	if r.sess != nil {
		_ = r.sess.Logoff()
		r.sess = nil
	}
	if r.conn != nil {
		_ = r.conn.Close()
		r.conn = nil
	}
	return errors.Join(errs...)
}
