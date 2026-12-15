package agentcleanup

import (
	"os/exec"
	"strings"
	"testing"
)

func TestLinuxScriptOptionsAndSyntax(t *testing.T) {
	s := LinuxScript(Options{Purge: true, KeepAccount: true})
	if !strings.HasPrefix(s, "set -- --purge --keep-account\n") || !strings.Contains(s, Linux) {
		t.Fatalf("script head: %q", s[:60])
	}
	if !strings.HasPrefix(LinuxScript(Options{}), "set -- \n") {
		t.Fatal("no-option script should clear $@")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	if out, err := exec.Command("sh", "-n", "-c", s).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v: %s", err, out)
	}
}

func TestWindowsScriptWrapsParamBlock(t *testing.T) {
	s := WindowsScript(Options{Purge: true})
	if !strings.HasPrefix(s, "& {\n") || !strings.HasSuffix(s, "} -Purge\n") || !strings.Contains(s, "param([switch]$Purge, [switch]$KeepAccount)") {
		t.Fatalf("bad wrapper: %q ... %q", s[:20], s[len(s)-30:])
	}
	// PowerShell 4.0 compatibility: no PS 5+ only syntax or cmdlets.
	for _, bad := range []string{"\nclass ", "using namespace", "Get-LocalUser", "Remove-LocalUser", "::new("} {
		if strings.Contains(Windows, bad) {
			t.Errorf("cleanup-windows.ps1 uses %q, which needs PowerShell 5+", bad)
		}
	}
}

func TestScriptsCoverInstallArtifacts(t *testing.T) {
	// Paths and names from internal/agent/install; keep the scripts in step.
	for _, want := range []string{"/etc/sudoers.d/patchwright", "/usr/local/bin/patchwright-agent", "/usr/local/bin/patchwright-agent.update",
		"/usr/local/lib/patchwright-agent", "/var/lib/patchwright-agent", "/etc/patchwright-agent", "patchwright-agent.service"} {
		if !strings.Contains(Linux, want) {
			t.Errorf("linux script misses %s", want)
		}
	}
	for _, want := range []string{"PatchwrightAgent", "patchwright-svc", "SeServiceLogonRight", "SeDenyNetworkLogonRight",
		"Patchwright agent service account", "S-1-5-32-544"} {
		if !strings.Contains(Windows, want) {
			t.Errorf("windows script misses %s", want)
		}
	}
}

func TestLinuxScriptRefusesNonRoot(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	out, err := exec.Command("id", "-u").Output()
	if err != nil || strings.TrimSpace(string(out)) == "0" {
		t.Skip("running as root; not executing a real cleanup")
	}
	o, err := exec.Command("sh", "-c", LinuxScript(Options{})).CombinedOutput()
	if err == nil || !strings.Contains(string(o), "must run as root") {
		t.Fatalf("got %v: %s", err, o)
	}
}
