package winrm

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"slices"
	"strings"
	"testing"

	"github.com/masterzen/winrm"
)

const (
	soapOpen  = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault">`
	soapShell = `<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`
	soapCmd   = `<s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`
)

func soapFault(code, text string) string {
	return soapOpen + `<s:Body><s:Fault><s:Reason><s:Text xml:lang="en-US">` + text + `</s:Text></s:Reason><s:Detail><f:WSManFault Code="` + code + `"/></s:Detail></s:Fault></s:Body></s:Envelope>`
}

func soapDone(code int, stderr string) string {
	return soapOpen + fmt.Sprintf(`<s:Body><rsp:ReceiveResponse><rsp:Stream Name="stderr" CommandId="C1">%s</rsp:Stream><rsp:CommandState CommandId="C1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`,
		base64.StdEncoding.EncodeToString([]byte(stderr)), code)
}

// wsman is a WinRM server that answers the requests of one command.
type wsman struct {
	log      []string // request kinds in order
	input    strings.Builder
	sendErr  string   // answer to every Send, when set
	receives []string // answers to Receive, in order
	cmdFault []string // faults for the first Command requests
}

var reStdin = regexp.MustCompile(`Name="stdin"[^>]*>([^<]*)<`)

func (s *wsman) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body, out := string(raw), soapOpen+`<s:Body/></s:Envelope>`
	for kind, part := range map[string]string{
		"create": "transfer/Create<", "command": "shell/Command<", "send": "shell/Send<",
		"receive": "shell/Receive<", "signal": "shell/Signal<", "delete": "transfer/Delete<",
	} {
		if !strings.Contains(body, part) {
			continue
		}
		s.log = append(s.log, kind)
		switch kind {
		case "create":
			out = soapOpen + soapShell
		case "command":
			out = soapOpen + soapCmd
			if len(s.cmdFault) > 0 {
				out, s.cmdFault = s.cmdFault[0], s.cmdFault[1:]
			}
		case "send":
			if m := reStdin.FindStringSubmatch(body); m != nil {
				b, _ := base64.StdEncoding.DecodeString(m[1])
				s.input.Write(b)
			}
			if s.sendErr != "" {
				out = s.sendErr
			}
		case "receive":
			out, s.receives = s.receives[0], s.receives[1:]
		}
	}
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	if strings.Contains(out, "<s:Fault>") {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, _ = io.WriteString(w, out)
}

func (s *wsman) remote(t *testing.T) libRemote {
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ep := &winrm.Endpoint{Host: u.Hostname(), Port: port}
	tr := winrm.NewClientWithDial(nil)
	p := winrm.NewParameters("PT60S", "en-US", 153600)
	p.TransportDecorator = func() winrm.Transporter { return tr }
	c, err := winrm.NewClientWithParameters(ep, "u", "p", p)
	if err != nil {
		t.Fatal(err)
	}
	return libRemote{c: c, tr: tr, ep: ep}
}

func pieces(p ...string) func() ([]byte, error) {
	return func() ([]byte, error) {
		if len(p) == 0 {
			return nil, io.EOF
		}
		b := p[0]
		p = p[1:]
		return []byte(b), nil
	}
}

// All input goes before the first "receive output", which would otherwise
// hold the only connection; "nothing yet" answers are not errors.
func TestRunInput(t *testing.T) {
	s := &wsman{receives: []string{soapFault(faultOperationTimeout, "timeout"), soapDone(3, "oops")}}
	var stderr strings.Builder
	code, err := s.remote(t).runInput(context.Background(), "x", pieces("ab", "cd"), io.Discard, &stderr)
	if err != nil || code != 3 || stderr.String() != "oops" {
		t.Fatalf("code %d, stderr %q, err %v", code, stderr.String(), err)
	}
	if s.input.String() != "abcd" {
		t.Errorf("input %q", s.input.String())
	}
	want := "create command send send send receive receive signal delete"
	if got := strings.Join(s.log, " "); got != want {
		t.Errorf("requests %q, want %q", got, want)
	}
}

// When the command has already failed, its own message is the useful one.
func TestRunInputCommandGone(t *testing.T) {
	s := &wsman{sendErr: soapFault("1", "pipe closed"), receives: []string{soapDone(1, "disk full")}}
	var stderr strings.Builder
	code, err := s.remote(t).runInput(context.Background(), "x", pieces("ab"), io.Discard, &stderr)
	if err != nil || code != 1 || stderr.String() != "disk full" {
		t.Fatalf("code %d, stderr %q, err %v", code, stderr.String(), err)
	}
}

func TestRunInputFault(t *testing.T) {
	quota := soapFault("2150859174", "The maximum number of concurrent operations for this user has been exceeded.")
	s := &wsman{sendErr: quota, receives: []string{quota}}
	_, err := s.remote(t).runInput(context.Background(), "x", pieces("ab"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "send input: WSMan fault 2150859174 The maximum number") {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Join(s.log, " "); !strings.HasSuffix(got, "signal delete") {
		t.Errorf("shell not cleaned up: %q", got)
	}
}

// Windows refuses to start a command while the account's old profile is
// being unloaded. Nothing ran yet, so both ways to run a command try again.
func TestProfileUnloading(t *testing.T) {
	old := profileRetryDelay
	profileRetryDelay = 0
	t.Cleanup(func() { profileRetryDelay = old })
	busy := soapFault(faultProfileUnloading, "marked for deletion")

	s := &wsman{cmdFault: []string{busy, soapFault(faultClassMissing, "Class not registered")}, receives: []string{soapDone(0, "")}}
	if code, err := s.remote(t).runInput(context.Background(), "x", pieces("ab"), io.Discard, io.Discard); err != nil || code != 0 {
		t.Fatalf("runInput: code %d, err %v", code, err)
	}
	if s.input.String() != "ab" {
		t.Errorf("input %q", s.input.String())
	}
	s = &wsman{cmdFault: []string{busy, busy}, receives: []string{soapDone(0, "")}}
	if code, err := s.remote(t).run(context.Background(), "x", io.Discard, io.Discard); err != nil || code != 0 {
		t.Fatalf("run: code %d, err %v", code, err)
	}
	s = &wsman{cmdFault: slices.Repeat([]string{busy}, 11)} // the first try and all ten retries
	if _, err := s.remote(t).run(context.Background(), "x", io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "marked for deletion") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunInputCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &wsman{}
	next := func() ([]byte, error) { cancel(); return []byte("ab"), nil }
	if _, err := s.remote(t).runInput(ctx, "x", next, io.Discard, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Join(s.log, " "); got != "create command send signal delete" {
		t.Errorf("requests %q", got)
	}
}

func TestWithFault(t *testing.T) {
	inner := errors.New("received error response")
	in := &winrm.ExecuteCommandError{Inner: inner, Body: soapFault("7", "The request was\n refused. ")}
	err := withFault(in)
	if !errors.Is(err, inner) || !strings.HasSuffix(err.Error(), ": WSMan fault 7 The request was refused.") {
		t.Fatalf("err = %v", err)
	}
	in.Body = "not xml"
	if got := withFault(in).Error(); got != inner.Error() {
		t.Fatalf("got %q", got)
	}
	if withFault(nil) != nil {
		t.Fatal("nil became an error")
	}
}
