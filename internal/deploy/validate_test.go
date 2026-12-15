package deploy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

type fakeConnector struct {
	t   *fake.Transport
	srv model.Server
	err error
}

func (c *fakeConnector) Connect(context.Context, int64) (transport.Transport, model.Server, error) {
	return c.t, c.srv, c.err
}

func TestValidatorChecksAndScripts(t *testing.T) {
	ctx := context.Background()
	ft := fake.New(transport.SSH).
		On("echo patchwright-ok", fake.Response{Stdout: "patchwright-ok\n"}).
		On("systemctl is-active nginx", fake.Response{Stdout: "active\n"}).
		On("systemctl is-active redis", fake.Response{Stdout: "inactive\n", ExitCode: 3}).
		On("curl -fsS localhost", fake.Response{Stdout: "hello\n"})

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(500)
		}
	}))
	defer httpSrv.Close()

	repo := NewMemRepo()
	s, _ := repo.CreateScript(ctx, ValidationScript{Name: "app", Shell: ShellPOSIX, Script: "curl -fsS localhost", TimeoutSec: 5})

	host := strings.TrimPrefix(httpSrv.URL, "http://")
	addr, port, _ := net.SplitHostPort(host)
	v := &Validator{
		Connector: &fakeConnector{t: ft, srv: model.Server{ID: 1, Address: addr, OSFamily: "linux"}},
		Scripts:   repo,
	}

	plan := DeploymentPlan{
		Checks: []BuiltinCheck{
			{Kind: CheckHostReachable},
			{Kind: CheckServiceRunning, Arg: "nginx"},
			{Kind: CheckTCPPort, Arg: port},
			{Kind: CheckHTTP200, Arg: "http://{host}:" + port + "/ok"},
		},
		Validations: []ValidationRef{{ScriptID: s.ID, Version: 1}},
	}
	out, err := v.Validate(ctx, 1, plan)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, `script "app" v1: PASS`) || !strings.Contains(out, "hello") {
		t.Fatalf("output:\n%s", out)
	}
	if ft.Commands[len(ft.Commands)-1].Shell != transport.POSIX {
		t.Fatal("expected posix shell")
	}

	plan.Checks = []BuiltinCheck{
		{Kind: CheckServiceRunning, Arg: "redis"},
		{Kind: CheckHTTP200, Arg: httpSrv.URL + "/bad"},
		{Kind: CheckServiceRunning, Arg: "x; rm -rf /"},
	}
	plan.Validations = nil
	out, err = v.Validate(ctx, 1, plan)
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatal(err)
	}
	if strings.Count(out, "FAIL") != 3 {
		t.Fatalf("output:\n%s", out)
	}
}

func TestValidatorWindowsServiceUsesPowerShell(t *testing.T) {
	ft := fake.New(transport.WinRM).On("Get-Service -Name 'W3SVC'", fake.Response{Stdout: "Running"})
	v := &Validator{Connector: &fakeConnector{t: ft, srv: model.Server{OSFamily: "windows"}}}
	if _, err := v.Validate(context.Background(), 1, DeploymentPlan{Checks: []BuiltinCheck{{Kind: CheckServiceRunning, Arg: "W3SVC"}}}); err != nil {
		t.Fatal(err)
	}
	if ft.Commands[0].Shell != transport.PowerShell {
		t.Fatal("expected powershell")
	}
}

func TestHealthCheckTimesOut(t *testing.T) {
	v := &Validator{Connector: &fakeConnector{err: errors.New("no route")}, PollInterval: 5 * time.Millisecond}
	err := v.HealthCheck(context.Background(), 1, 30*time.Millisecond)
	if !errors.Is(err, ErrValidationFailed) {
		t.Fatal(err)
	}
	ok := &Validator{Connector: &fakeConnector{t: fake.New(transport.SSH).On("echo", fake.Response{})}}
	if err := ok.HealthCheck(context.Background(), 1, time.Second); err != nil {
		t.Fatal(err)
	}
}

// A plan's values and the server's own values are written into the script;
// the server's win, and the output names what was used.
func TestValidatorWritesSettingsIntoScript(t *testing.T) {
	ctx := context.Background()
	ft := fake.New(transport.SSH).On("echo hi", fake.Response{Stdout: "hi\n"})
	repo := NewMemRepo()
	src := "# @param SERVICES services \"S\"\n# @param WAIT number \"W\"\nSERVICES=\"sshd\"\nWAIT=300\necho hi\n"
	s, _ := repo.CreateScript(ctx, ValidationScript{Name: "app", Shell: ShellPOSIX, Script: src, TimeoutSec: 5})
	own := &memParams{m: map[string]map[string]string{"server1/" + itoa(s.ID): {"SERVICES": "nginx"}}}
	v := &Validator{Connector: &fakeConnector{t: ft, srv: model.Server{ID: 1, OSFamily: "linux"}}, Scripts: repo, Overrides: own}
	out, err := v.RunHook(ctx, 1, ValidationRef{ScriptID: s.ID, Params: map[string]string{"SERVICES": "sshd cron", "WAIT": "30"}})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	sent := ft.Commands[len(ft.Commands)-1].Script
	if !strings.Contains(sent, "SERVICES='nginx'\nWAIT=30\n") || strings.Contains(sent, "cron") {
		t.Fatalf("script sent:\n%s", sent)
	}
	if !strings.Contains(out, `SERVICES = "nginx"`) {
		t.Fatalf("output lacks the settings:\n%s", out)
	}
	// A value that fails its type stops the run before anything is sent.
	n := len(ft.Commands)
	if _, err := v.RunHook(ctx, 1, ValidationRef{ScriptID: s.ID, Params: map[string]string{"WAIT": "x"}}); err == nil || len(ft.Commands) != n {
		t.Fatalf("bad value ran: %v", err)
	}
}

// A POSIX script saved with Windows line endings still reaches sh with Unix
// ones; a PowerShell script is sent as it is.
func TestValidatorSendsPOSIXScriptsWithUnixLineEndings(t *testing.T) {
	ctx := context.Background()
	ft := fake.New(transport.SSH).On("echo", fake.Response{})
	repo := NewMemRepo()
	v := &Validator{Connector: &fakeConnector{t: ft, srv: model.Server{ID: 1, OSFamily: "linux"}}, Scripts: repo}
	for _, c := range []struct {
		shell ScriptShell
		want  string
	}{
		{ShellPOSIX, "while :; do\necho hi\ndone\n"},
		{ShellPowerShell, "while :; do\r\necho hi\r\ndone\r\n"},
	} {
		s, _ := repo.CreateScript(ctx, ValidationScript{Name: string(c.shell), Shell: c.shell, Script: "while :; do\r\necho hi\r\ndone\r\n", TimeoutSec: 5})
		if out, err := v.RunHook(ctx, 1, ValidationRef{ScriptID: s.ID}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if got := ft.Commands[len(ft.Commands)-1].Script; got != c.want {
			t.Fatalf("%s script sent: %q", c.shell, got)
		}
	}
}
