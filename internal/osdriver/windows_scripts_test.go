package osdriver

import (
	"io/fs"
	"testing"

	"github.com/wilminator/patchwright/internal/pslint"
)

func TestWindowsScriptsArePowerShell4Compatible(t *testing.T) {
	files, err := fs.Glob(winScriptFS, "winscripts/*.ps1")
	if err != nil || len(files) < 10 {
		t.Fatalf("embedded scripts: %v %v", files, err)
	}
	for _, f := range files {
		b, err := winScriptFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// The rules (PowerShell 4.0 syntax, no here-strings, ASCII only)
		// live in package pslint so every package with scripts shares them.
		for _, problem := range pslint.ScriptProblems(string(b)) {
			t.Errorf("%s: %s", f, problem)
		}
	}
}

// -EncodedCommand doubles the script (UTF-16) and base64 grows it by 4/3.
// Over SSH the command line goes through cmd.exe, capped at 8191 characters,
// so every built script must stay under that (with room for the
// "powershell -NoProfile -EncodedCommand" prefix).
func TestWindowsScriptsFitOnCommandLine(t *testing.T) {
	for _, name := range []string{"detect", "inventory", "updates", "pendingreboot", "restart",
		"install-prepare", "install-start", "install-poll", "install-cleanup"} {
		s, err := winBuildScript(name, map[string]any{"dir": `C:\ProgramData\Patchwright\install-0123456789abcdef`, "offset": 123456})
		if err != nil {
			t.Fatal(err)
		}
		encoded := (len(s)*2 + 2) / 3 * 4
		t.Logf("%s: %d bytes, %d encoded", name, len(s), encoded)
		if encoded > 8000 {
			t.Errorf("%s: encoded command is %d characters", name, encoded)
		}
	}
}
