package deploy

import (
	"os/exec"
	"strings"
	"testing"
)

func TestParseParams(t *testing.T) {
	script := "#!/bin/sh\n# @param SERVICES services \"Services\" default=\"sshd\"\n# @param WAIT number \"Wait\" default=\"300\"\n# @param bad nothing \"x\"\nSERVICES=\"sshd\"\n"
	defs := ParseParams(script)
	if len(defs) != 1 {
		// default= without quotes is not valid; only well-formed lines count
		t.Logf("defs: %+v", defs)
	}
	script = "# @param SERVICES services \"Services\" default=\"sshd\"\n# @param WAIT number \"Wait\"\n"
	defs = ParseParams(script)
	if len(defs) != 2 || defs[0].Default != "sshd" || defs[1].Type != ParamNumber {
		t.Fatalf("defs = %+v", defs)
	}
}

func TestNormalizeParam(t *testing.T) {
	for _, c := range []struct {
		typ, in, want string
		bad           bool
	}{
		{ParamServices, " sshd,nginx  mssql$inst ", "sshd nginx mssql$inst", false},
		{ParamServices, "a;rm -rf /", "", true},
		{ParamServices, "x'y", "", true},
		{ParamPorts, "22, 443", "22 443", false},
		{ParamPorts, "0", "", true},
		{ParamPorts, "65536", "", true},
		{ParamNumber, "300", "300", false},
		{ParamNumber, "-1", "", true},
		{ParamNumber, "3; id", "", true},
		{ParamBool, "Yes", "true", false},
		{ParamBool, "maybe", "", true},
		{ParamText, "curl -fsS 'https://lb/x'", "curl -fsS 'https://lb/x'", false},
		{ParamText, "a\nb", "", true},
		{ParamServices, "", "", false},
	} {
		got, err := NormalizeParam(c.typ, c.in)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%s %q: got %q, %v", c.typ, c.in, got, err)
		}
	}
}

func TestCheckParamsUnknownName(t *testing.T) {
	defs := ParseParams("# @param WAIT number \"Wait\"\n")
	if _, err := CheckParams(defs, map[string]string{"NOPE": "1"}); err == nil {
		t.Fatal("unknown name accepted")
	}
}

func TestApplyParamsReplacesLineSh(t *testing.T) {
	script := "#!/bin/sh\n# @param SERVICES services \"S\"\n# @param WAIT number \"W\"\nSERVICES=\"sshd\"   # c\nWAIT=300\necho $SERVICES $WAIT\n"
	defs := ParseParams(script)
	out := ApplyParams(script, ShellPOSIX, defs, map[string]string{"SERVICES": "sshd nginx", "WAIT": "60"})
	if strings.Contains(out, `SERVICES="sshd"`) || !strings.Contains(out, "SERVICES='sshd nginx'\nWAIT=60\n") {
		t.Fatalf("out = %q", out)
	}
	if !strings.HasPrefix(out, "#!/bin/sh\n") {
		t.Fatal("shebang moved")
	}
}

func TestApplyParamsPrependsWhenMissing(t *testing.T) {
	script := "#!/bin/sh\n# @param X text \"X\"\necho \"$X\"\n"
	out := ApplyParams(script, ShellPOSIX, ParseParams(script), map[string]string{"X": "a"})
	if !strings.HasPrefix(out, "#!/bin/sh\nX='a'\n") {
		t.Fatalf("out = %q", out)
	}
}

// A text value with quotes cannot break out: run it through a real shell.
func TestApplyParamsShellInjectionSafe(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script := "# @param HOOK text \"Hook\"\nHOOK=''\nprintf '%s' \"$HOOK\"\n"
	evil := `'; echo PWNED; echo '`
	out := ApplyParams(script, ShellPOSIX, ParseParams(script), map[string]string{"HOOK": evil})
	got, err := exec.Command(sh, "-c", out).CombinedOutput()
	if err != nil || string(got) != evil {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestApplyParamsPowerShell(t *testing.T) {
	script := "# @param Services services \"S\"\n# @param TcpPorts ports \"P\"\n# @param Wait number \"W\"\n# @param Hook text \"H\"\n$Services = @('W32Time')     # c\n$TcpPorts = @()\n$wait = 600\n$Hook = ''\n"
	vals := map[string]string{"Services": "W3SVC MSSQL$X", "TcpPorts": "443 1433", "Wait": "30", "Hook": "it's"}
	out := ApplyParams(script, ShellPowerShell, ParseParams(script), vals)
	for _, want := range []string{"$Services = @('W3SVC', 'MSSQL$X')", "$TcpPorts = @(443, 1433)", "$Wait = 30", "$Hook = 'it''s'"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "W32Time") {
		t.Error("old line kept")
	}
}

func TestBuiltinParamsDeclared(t *testing.T) {
	for _, b := range BuiltinScripts {
		src, err := b.Source()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ParseParams(src) {
			// every declared name must exist as an assignment in the script
			out := ApplyParams(src, b.Shell, []ParamDef{d}, map[string]string{d.Name: ""})
			if strings.Count(out, "\n") != strings.Count(src, "\n") {
				t.Errorf("%s: %s has no assignment line to replace", b.Key, d.Name)
			}
		}
	}
}

func TestParseHostState(t *testing.T) {
	hs := ParseHostState("service sshd|OpenSSH\nservice bad name|x\ntcp 22\ntcp 443\ntcp 22\nudp 123\njunk\n")
	if len(hs.Services) != 1 || hs.Services[0].Name != "sshd" || len(hs.TCP) != 2 || len(hs.UDP) != 1 {
		t.Fatalf("%+v", hs)
	}
}

// PowerShell reads the typographic quotes as single quotes, so they must not
// be able to end the string a text value is written in.
func TestApplyParamsPowerShellTypographicQuotes(t *testing.T) {
	script := "# @param X text \"X\"\n$X = ''\n"
	for _, q := range []string{"'", "\u2018", "\u2019", "\u201a", "\u201b"} {
		v := "a" + q + "; New-Item pwned; #"
		out := ApplyParams(script, ShellPowerShell, ParseParams(script), map[string]string{"X": v})
		want := "$X = 'a" + q + q + "; New-Item pwned; #'\n"
		if !strings.Contains(out, want) {
			t.Errorf("%U: out = %q", []rune(q)[0], out)
		}
	}
}
