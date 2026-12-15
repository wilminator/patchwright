package winrm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
)

// faultOperationTimeout is WinRM's answer to a "receive output" request when
// the command wrote nothing in the meantime. It means "ask again".
const faultOperationTimeout = "2150858793"

// runInput runs a command and feeds it standard input: each call of next
// gives one request's worth, until io.EOF.
//
// The library can send input too, but it always has a "receive output"
// request open meanwhile. Our connections carry one request at a time
// (NTLM and Kerberos authenticate the connection), so every piece of input
// would wait up to a minute for output that is not coming. Here all input
// goes first and the output is read afterwards. That suits commands that
// are silent until their input ends, like Put's.
func (l libRemote) runInput(ctx context.Context, line string, next func() ([]byte, error), stdout, stderr io.Writer) (int, error) {
	u := endpointURL(l.ep)
	p := &l.c.Parameters
	var shell, cmd string
	closeShell := func() { _, _ = l.post(winrm.NewDeleteShellRequest(u, shell, p)) }
	err := retryStart(ctx, l.notices(ctx), func() error {
		resp, err := l.post(winrm.NewOpenShellRequest(u, p))
		if err == nil {
			shell, err = winrm.ParseOpenShellResponse(resp)
		}
		if err != nil {
			return fmt.Errorf("open shell: %w", err)
		}
		resp, err = l.post(winrm.NewExecuteCommandRequest(u, shell, line, nil, p))
		if err == nil {
			cmd, err = winrm.ParseExecuteCommandResponse(resp)
		}
		if err != nil {
			closeShell()
			return fmt.Errorf("start command: %w", err)
		}
		return nil
	})
	if err != nil {
		return -1, err
	}
	defer closeShell()
	// Ends the command if it still runs, and frees it on the server.
	defer func() { _, _ = l.post(winrm.NewSignalRequest(u, shell, cmd, p)) }()

	receive := func() (bool, int, error) {
		resp, err := l.post(winrm.NewGetOutputRequest(u, shell, cmd, "stdout stderr", p))
		if err != nil {
			var f *faultError
			if errors.As(err, &f) && f.code == faultOperationTimeout {
				return false, 0, nil
			}
			return false, 0, fmt.Errorf("read output: %w", err)
		}
		return winrm.ParseSlurpOutputErrResponse(resp, stdout, stderr)
	}

	for {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		data, err := next()
		end := errors.Is(err, io.EOF)
		if err != nil && !end {
			return -1, err
		}
		if _, err := l.post(winrm.NewSendInputRequest(u, shell, cmd, data, end, p)); err != nil {
			// The command may have failed and ended, which makes Windows
			// refuse more input. Its own message explains more then.
			if done, code, rerr := receive(); rerr == nil && done && code != 0 {
				return code, nil
			}
			return -1, fmt.Errorf("send input: %w", err)
		}
		if end {
			break
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		done, code, err := receive()
		if err != nil {
			return -1, err
		}
		if done {
			return code, nil
		}
	}
}

// post sends one request and returns the answer, or an error if the answer
// is a fault.
func (l libRemote) post(m *soap.SoapMessage) (string, error) {
	defer m.Free()
	resp, err := l.tr.Post(l.c, m)
	if err != nil {
		// The Kerberos transport puts the fault in the error's text.
		if i := strings.IndexByte(err.Error(), '<'); i >= 0 {
			if f := parseFault(err.Error()[i:]); f != nil {
				return "", f
			}
		}
		return "", err
	}
	if f := parseFault(resp); f != nil {
		return "", f
	}
	return resp, nil
}

// endpointURL is the address the library builds for itself but does not
// export.
func endpointURL(ep *winrm.Endpoint) string {
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), Path: "/wsman"}
	if ep.HTTPS {
		u.Scheme = "https"
	}
	return u.String()
}
