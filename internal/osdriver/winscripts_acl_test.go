package osdriver

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// icacls /grant with inheritance flags and /T strips every permission from the
// files it reaches, the agent's identity files among them.
func TestNoRecursiveInheritableGrant(t *testing.T) {
	bad := regexp.MustCompile(`(?m)^.*\(OI\)\(CI\).*'/T'.*$`)
	for _, dir := range []string{"winscripts", "../winrmhttps/winscripts"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.ps1"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no scripts in %s: %v", dir, err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if m := bad.Find(b); m != nil {
				t.Errorf("%s: %s", f, m)
			}
		}
	}
}
