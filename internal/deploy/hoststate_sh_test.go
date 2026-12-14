package deploy

import (
	"os"
	"os/exec"
	"testing"
)

// The Linux script runs under a real shell with stub systemctl and ss.
func TestHostStateShellScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := writeExec(dir+"/"+name, body); err != nil {
			t.Fatal(err)
		}
	}
	write("systemctl", "#!/bin/sh\nprintf 'sshd.service loaded active running OpenSSH server\\nnginx.service loaded active running A web server\\n'\n")
	write("ss", "#!/bin/sh\ncase \"$*\" in *-tln*) printf '0.0.0.0:22\\n[::]:443\\n' | awk '{print \"LISTEN 0 128 \"$1\" 0.0.0.0:*\"}';; *-uln*) echo 'UNCONN 0 0 127.0.0.1:123 0.0.0.0:*';; esac\n")
	cmd := exec.Command(sh, "-c", hostStateSH)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	hs := ParseHostState(string(out))
	if len(hs.Services) != 2 || hs.Services[0].Name != "nginx" || hs.Services[1].Description != "OpenSSH server" {
		t.Fatalf("services %+v", hs.Services)
	}
	if len(hs.TCP) != 2 || hs.TCP[0] != 22 || hs.TCP[1] != 443 || len(hs.UDP) != 1 || hs.UDP[0] != 123 {
		t.Fatalf("ports %+v %+v\n%s", hs.TCP, hs.UDP, out)
	}
}

func writeExec(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o755)
}
