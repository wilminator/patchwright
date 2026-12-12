package deploy

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/pslint"
)

func TestBuiltinScriptsAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range BuiltinScripts {
		if seen[b.Key] {
			t.Fatalf("duplicate key %s", b.Key)
		}
		seen[b.Key] = true
		src, err := b.Source()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(src, "Patchwright built-in:") {
			t.Errorf("%s: missing header", b.Key)
		}
		switch b.Shell {
		case ShellPowerShell:
			if p := pslint.ScriptProblems(src); len(p) > 0 {
				t.Errorf("%s: %v", b.Key, p)
			}
		case ShellPOSIX:
			if out, err := exec.Command("dash", "-n", filepath.Join("builtin", b.Key+".sh")).CombinedOutput(); err != nil {
				t.Errorf("%s: sh -n: %s", b.Key, out)
			}
		}
		if b.Role == "" || b.Description == "" || b.TimeoutSec <= 0 {
			t.Errorf("%s: incomplete metadata", b.Key)
		}
	}
	entries, _ := os.ReadDir("builtin")
	if len(entries) != len(BuiltinScripts) {
		t.Errorf("%d files in builtin/ but %d registered", len(entries), len(BuiltinScripts))
	}
}

func TestSeedBuiltinScriptsIsIdempotentAndVersioned(t *testing.T) {
	ctx := context.Background()
	repo := NewMemRepo()
	for i := 0; i < 2; i++ {
		if err := SeedBuiltinScripts(ctx, repo); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := repo.ListScripts(ctx)
	if len(list) != len(BuiltinScripts) {
		t.Fatalf("got %d scripts", len(list))
	}
	for _, s := range list {
		if !s.Builtin || s.Version != 1 || s.Role == "" {
			t.Errorf("%+v", s)
		}
	}
	// A changed built-in (a new release) adds version 2.
	changed := ValidationScript{BuiltinKey: BuiltinScripts[0].Key, Name: BuiltinScripts[0].Name, Role: RoleCapture,
		OSFamily: "linux", Shell: ShellPOSIX, Script: "#!/bin/sh\necho new\n", TimeoutSec: 60}
	if err := repo.UpsertBuiltinScript(ctx, changed); err != nil {
		t.Fatal(err)
	}
	vs, _ := repo.ListScriptVersions(ctx, list[0].ID)
	if len(vs) != 2 || vs[0].Version != 2 {
		t.Fatalf("versions: %+v", vs)
	}
}

// --- run the Linux scripts against stubbed systemctl/ss ---

// runSh runs script (with WAIT forced to 0) in dash with stubs first in PATH.
func runSh(t *testing.T, key, bin, state string, env ...string) (string, int) {
	t.Helper()
	src, _ := os.ReadFile(filepath.Join("builtin", key+".sh"))
	text := strings.ReplaceAll(string(src), "WAIT=300", "WAIT=0")
	text = strings.ReplaceAll(text, "/var/lib/patchwright", state)
	text = strings.ReplaceAll(text, `FALLBACK_DIR=/var/tmp/patchwright-$(id -u)`, "FALLBACK_DIR="+state+"-fb")
	text = strings.ReplaceAll(text, `FALLBACK_DIR=/var/tmp/patchwright-$(id -u)   # survives a reboot, unlike /tmp`, "FALLBACK_DIR="+state+"-fb")
	f := filepath.Join(t.TempDir(), "s.sh")
	os.WriteFile(f, []byte(text), 0o755)
	cmd := exec.Command("dash", f)
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + t.TempDir()}, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// stubs writes fake systemctl and ss. services/failed/ports are the "host".
func stubs(t *testing.T, services, failed, ports []string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var sc, fc, pc strings.Builder
	for _, s := range services {
		sc.WriteString(s + " loaded active running desc\n")
	}
	for _, s := range failed {
		fc.WriteString(s + " loaded failed failed desc\n")
	}
	for _, p := range ports { // "tcp:22"
		proto, port, _ := strings.Cut(p, ":")
		pc.WriteString(proto + " LISTEN 0 128 0.0.0.0:" + port + " 0.0.0.0:*\n")
	}
	write("systemctl", `case "$*" in
*"--state=active"*) cat <<'X'
`+sc.String()+`X
;;
*"--state=failed"*) cat <<'X'
`+fc.String()+`X
;;
"is-system-running") echo running;;
show*firstboot.service) printf 'Type=oneshot\nConditionResult=no\nConditionTimestampMonotonic=1521499\n';;
show*disabled.service) printf 'Type=oneshot\nConditionResult=no\nConditionTimestampMonotonic=0\n';;
show*) printf 'Type=simple\nConditionResult=no\nConditionTimestampMonotonic=1521499\n';;
is-active*) n=$3; [ -z "$n" ] && n=$2; grep -q "^$n " `+filepath.Join(dir, "active")+`;;
esac`)
	os.WriteFile(filepath.Join(dir, "active"), []byte(sc.String()), 0o644)
	// ss -H -tuln: Netid State Recv Send Local Peer; -tln / -uln: no Netid.
	write("ss", `case "$*" in
*"-tuln"*) cat <<'X'
`+pc.String()+`X
;;
*"-tln"*) grep '^tcp' <<'X' | cut -d' ' -f2-
`+pc.String()+`X
;;
*"-uln"*) grep '^udp' <<'X' | cut -d' ' -f2-
`+pc.String()+`X
;;
esac`)
	return dir
}

func TestLinuxCapturedStateRoundTrip(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	os.MkdirAll(state, 0o755)
	before := stubs(t, []string{"sshd.service", "nginx.service"}, nil, []string{"tcp:22", "tcp:443"})
	if out, code := runSh(t, "linux-capture-state", before, state); code != 0 {
		t.Fatalf("capture: %d %s", code, out)
	}
	// Everything back: pass.
	if out, code := runSh(t, "linux-validate-captured-state", before, state); code != 0 || !strings.Contains(out, "PASS") {
		t.Fatalf("same state: %d %s", code, out)
	}
	// nginx and port 443 gone, a new unit failed: fail and name all three.
	after := stubs(t, []string{"sshd.service"}, []string{"foo.service"}, []string{"tcp:22"})
	out, code := runSh(t, "linux-validate-captured-state", after, state)
	if code == 0 {
		t.Fatalf("expected failure: %s", out)
	}
	for _, want := range []string{"MISSING service (was active): nginx.service", "MISSING port (was listening): tcp 443", "NEW failed unit: foo.service"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// A one-shot unit this boot did not need is fine, a disabled one is not.
	ran := stubs(t, []string{"sshd.service", "firstboot.service", "disabled.service"}, nil, []string{"tcp:22"})
	if out, code := runSh(t, "linux-capture-state", ran, state); code != 0 {
		t.Fatalf("capture: %d %s", code, out)
	}
	out, code = runSh(t, "linux-validate-captured-state", stubs(t, []string{"sshd.service"}, nil, []string{"tcp:22"}), state)
	if code == 0 || strings.Contains(out, "firstboot") || !strings.Contains(out, "MISSING service (was active): disabled.service") {
		t.Fatalf("one-shot units: %d %s", code, out)
	}
	// Without a baseline it only checks that the system booted.
	empty := filepath.Join(t.TempDir(), "none")
	if out, code := runSh(t, "linux-validate-captured-state", after, empty); code != 0 || !strings.Contains(out, "no captured baseline") {
		t.Fatalf("no baseline: %d %s", code, out)
	}
}

func TestLinuxExpectedState(t *testing.T) {
	host := stubs(t, []string{"sshd.service", "nginx.service"}, nil, []string{"tcp:22", "tcp:443", "udp:123"})
	edit := func(services, tcp, udp string) string {
		src, _ := os.ReadFile("builtin/linux-validate-expected-state.sh")
		s := string(src)
		s = strings.Replace(s, `SERVICES="sshd"`, `SERVICES="`+services+`"`, 1)
		s = strings.Replace(s, `TCP_PORTS="22"`, `TCP_PORTS="`+tcp+`"`, 1)
		s = strings.Replace(s, `UDP_PORTS=""`, `UDP_PORTS="`+udp+`"`, 1)
		return s
	}
	run := func(script string) (string, int) {
		f := filepath.Join(t.TempDir(), "e.sh")
		os.WriteFile(f, []byte(strings.Replace(script, "WAIT=300", "WAIT=0", 1)), 0o755)
		cmd := exec.Command("dash", f)
		cmd.Env = []string{"PATH=" + host + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), ee.ExitCode()
		}
		return string(out), 0
	}
	if out, code := run(edit("sshd nginx", "22 443", "123")); code != 0 {
		t.Fatalf("all present: %d %s", code, out)
	}
	out, code := run(edit("sshd mysqld", "22 8443", "53"))
	if code == 0 {
		t.Fatalf("expected failure: %s", out)
	}
	for _, want := range []string{"service mysqld.service is not active", "tcp port 8443 is not listening", "udp port 53 is not listening"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "sshd.service is not active") || strings.Contains(out, "tcp port 22 ") {
		t.Errorf("reported something that is fine:\n%s", out)
	}
}

func TestLinuxDrainResumeGenericNoopAndMarker(t *testing.T) {
	bin := stubs(t, nil, nil, nil)
	if out, code := runSh(t, "linux-drain-generic", bin, t.TempDir()); code != 0 || !strings.Contains(out, "no action") {
		t.Fatalf("%d %s", code, out)
	}
	marker := filepath.Join(t.TempDir(), "m", "maint")
	for key, want := range map[string]string{"linux-drain-generic": "created", "linux-resume-generic": "removed"} {
		src, _ := os.ReadFile("builtin/" + key + ".sh")
		s := strings.Replace(string(src), `MAINT_FILE=""`, `MAINT_FILE="`+marker+`"`, 1)
		s = strings.Replace(s, `LB_HOOK=""`, `LB_HOOK="echo hook-ran"`, 1)
		f := filepath.Join(t.TempDir(), "x.sh")
		os.WriteFile(f, []byte(s), 0o755)
		out, err := exec.Command("dash", f).CombinedOutput()
		if err != nil || !strings.Contains(string(out), want) || !strings.Contains(string(out), "hook") {
			t.Fatalf("%s: %v %s", key, err, out)
		}
		_, statErr := os.Stat(marker)
		if (key == "linux-drain-generic") != (statErr == nil) {
			t.Fatalf("%s: marker state wrong (%v)", key, statErr)
		}
	}
}

func TestBuiltinReadOnlyAndCopy(t *testing.T) {
	h := newHarness(1)
	if err := SeedBuiltinScripts(context.Background(), h.repo); err != nil {
		t.Fatal(err)
	}
	api := &Handler{Repo: h.repo, Orch: h.o, Inventory: h.inv}
	mux := http.NewServeMux()
	api.Routes(mux)
	admin := auth.Principal{Username: "root", Roles: []model.Role{model.RoleAdmin}}

	var list struct{ Items []ValidationScript }
	if c := apiCall(t, mux, admin, "GET", "/api/v1/validation-scripts", nil, &list); c != 200 || len(list.Items) != len(BuiltinScripts) {
		t.Fatal(c, len(list.Items))
	}
	b := list.Items[0]
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/validation-scripts/"+itoa(b.ID), map[string]any{"name": "x", "script": "true"}, nil); c != 409 {
		t.Fatalf("edit built-in: %d", c)
	}
	if c := apiCall(t, mux, admin, "DELETE", "/api/v1/validation-scripts/"+itoa(b.ID), nil, nil); c != 409 {
		t.Fatalf("delete built-in: %d", c)
	}
	var cp ValidationScript
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts/"+itoa(b.ID)+"/copy", map[string]any{"name": "mine"}, &cp); c != 201 {
		t.Fatal(c)
	}
	if cp.Builtin || cp.Script != b.Script || cp.Role != b.Role || cp.Version != 1 {
		t.Fatalf("copy %+v", cp)
	}
	if c := apiCall(t, mux, admin, "PUT", "/api/v1/validation-scripts/"+itoa(cp.ID), map[string]any{"name": "mine", "script": "echo hi"}, nil); c != 200 {
		t.Fatalf("edit copy: %d", c)
	}
	if c := apiCall(t, mux, admin, "POST", "/api/v1/validation-scripts", map[string]any{"name": "r", "script": "true", "role": "bogus"}, nil); c != 400 {
		t.Fatalf("bad role: %d", c)
	}
}

func TestCaptureRunsBeforeInstallOnlyWhenRebooting(t *testing.T) {
	h := newHarness(2)
	cap := h.script(t, "capture")
	d := h.startAndRun(t, h.plan(t, DeploymentPlan{Captures: []ValidationRef{{ScriptID: *cap}}}))
	if d.Status != DeploySucceeded {
		t.Fatal(d.Status, d.Error)
	}
	if len(h.val.hooks) != 2 {
		t.Fatalf("hooks %v", h.val.hooks)
	}
	for _, s := range d.Servers {
		if !s.Captured || !strings.Contains(s.CaptureOutput, "hook ok") {
			t.Errorf("server %d: %+v", s.ServerID, s)
		}
	}
	if d.Plan.Captures[0].Version != 1 {
		t.Fatalf("not pinned: %+v", d.Plan.Captures)
	}

	// No reboot planned: nothing to compare with, so no capture.
	h2 := newHarness(1)
	cap2 := h2.script(t, "capture")
	d2 := h2.startAndRun(t, h2.plan(t, DeploymentPlan{Reboot: RebootNever, Captures: []ValidationRef{{ScriptID: *cap2}}}))
	if d2.Status != DeploySucceeded || len(h2.val.hooks) != 0 {
		t.Fatalf("%s hooks %v", d2.Status, h2.val.hooks)
	}

	// A failing capture fails the server before anything is installed.
	h3 := newHarness(1)
	cap3 := h3.script(t, "capture")
	h3.val.hookFail = map[int64]bool{1: true}
	d3 := h3.startAndRun(t, h3.plan(t, DeploymentPlan{Captures: []ValidationRef{{ScriptID: *cap3}}}))
	if d3.Servers[0].Stage != StageFailed || d3.Servers[0].InstallJobID != nil {
		t.Fatalf("%+v", d3.Servers[0])
	}
}

func TestPGSeedBuiltinScripts(t *testing.T) {
	g := newTestPG(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := SeedBuiltinScripts(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	list, err := g.ListScripts(ctx)
	if err != nil || len(list) != len(BuiltinScripts) {
		t.Fatal(err, len(list))
	}
	for _, s := range list {
		if !s.Builtin || s.Version != 1 || s.Role == "" || s.Description == "" {
			t.Fatalf("%+v", s)
		}
	}
	changed := ValidationScript{BuiltinKey: BuiltinScripts[0].Key, Name: BuiltinScripts[0].Name, Role: RoleCapture,
		OSFamily: "linux", Shell: ShellPOSIX, Script: "echo new", TimeoutSec: 60}
	if err := g.UpsertBuiltinScript(ctx, changed); err != nil {
		t.Fatal(err)
	}
	vs, _ := g.ListScriptVersions(ctx, list[0].ID)
	if len(vs) != 2 || vs[0].Script != "echo new" {
		t.Fatalf("%+v", vs)
	}
}
