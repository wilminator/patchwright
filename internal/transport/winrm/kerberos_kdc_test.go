package winrm

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/wilminator/patchwright/internal/transport"
)

// TestKerberosAgainstKDC is an integration test: test/kerberos/run.sh
// starts a real MIT KDC and sets the environment. Without it the test
// skips. It proves the whole client path (TGT, service ticket, SPNEGO
// header, WinRM shell) against a server that only accepts requests
// carrying a ticket it can decrypt with its own key, as Windows does.
func TestKerberosAgainstKDC(t *testing.T) {
	conf := os.Getenv("PATCHWRIGHT_TEST_KRB5_CONF")
	ktPath := os.Getenv("PATCHWRIGHT_TEST_KRB5_KEYTAB")
	if conf == "" || ktPath == "" {
		t.Skip("no test KDC; run test/kerberos/run.sh")
	}
	kt, err := keytab.Load(ktPath)
	if err != nil {
		t.Fatal(err)
	}
	var authed atomic.Int32
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authed.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, fakeWSMan(string(body)))
	})
	srv := httptest.NewTLSServer(spnego.SPNEGOKRB5Authenticate(inner, kt, service.DecodePAC(false)))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := Config{
		Address:  "localhost", // SPN HTTP/localhost is in the test keytab
		Port:     port,
		Insecure: true,
		Username: os.Getenv("PATCHWRIGHT_TEST_KRB5_USER"),
		Password: os.Getenv("PATCHWRIGHT_TEST_KRB5_PASSWORD"),
		Auth:     AuthKerberos,
		Krb5Conf: conf,
	}
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	res, err := c.Run(context.Background(), transport.Command{Shell: transport.PowerShell, Script: "Get-Date"})
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "patchwright" {
		t.Fatalf("run: %+v %v", res, err)
	}
	if authed.Load() == 0 {
		t.Fatal("no authenticated request reached the server")
	}

	// A wrong password must fail at Dial, with the hint.
	cfg.Password = "wrong"
	if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "wrong password") {
		t.Errorf("wrong password: %v", err)
	}
}

// fakeWSMan answers the four WS-Management shell operations the client
// uses with the smallest valid responses: every command prints
// "patchwright" and exits 0.
func fakeWSMan(req string) string {
	const env = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>%s</a:Action></s:Header><s:Body>%s</s:Body></s:Envelope>`
	const id = "11111111-2222-3333-4444-555555555555"
	switch {
	case strings.Contains(req, "transfer/Create"):
		return fmt.Sprintf(env, "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse", `<x:ResourceCreated><a:ReferenceParameters><w:SelectorSet><w:Selector Name="ShellId">`+id+`</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell><rsp:ShellId>`+id+`</rsp:ShellId></rsp:Shell>`)
	case strings.Contains(req, "shell/Command<"), strings.Contains(req, "shell/Command\""):
		return fmt.Sprintf(env, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse", `<rsp:CommandResponse><rsp:CommandId>`+id+`</rsp:CommandId></rsp:CommandResponse>`)
	case strings.Contains(req, "shell/Receive"):
		out := base64.StdEncoding.EncodeToString([]byte("patchwright\r\n"))
		return fmt.Sprintf(env, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse", `<rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="`+id+`">`+out+`</rsp:Stream><rsp:Stream Name="stdout" CommandId="`+id+`" End="true"></rsp:Stream><rsp:CommandState CommandId="`+id+`" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`)
	default: // Signal, Delete
		return fmt.Sprintf(env, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse", ``)
	}
}
