package krb

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestConfPathSkipsDeadKDC: one of two domain controllers is off. The
// library picks at random, so only a file without the dead one keeps it
// from costing 5 seconds per exchange.
func TestConfPathSkipsDeadKDC(t *testing.T) {
	old := kdcProbeTimeout
	kdcProbeTimeout = 500 * time.Millisecond
	t.Cleanup(func() { kdcProbeTimeout = old })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	live := l.Addr().String()
	const dead = "10.255.255.1:88" // nothing answers here

	write := func(text string) string {
		p := filepath.Join(t.TempDir(), "krb5.conf")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	head := "[libdefaults]\n    default_realm = EXAMPLE.TEST\n    dns_lookup_kdc = false\n\n[realms]\n    EXAMPLE.TEST = {\n"
	orig := write(head + "        kdc = " + dead + "\n        kdc = " + live + "\n    }\n")
	got, err := ConfPath(orig, "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), dead) || !strings.Contains(string(text), live) {
		t.Errorf("want only the live KDC, got:\n%s", text)
	}

	// Nothing to leave out, or nothing to keep: the operator's own file.
	for _, kdcs := range []string{
		"        kdc = " + live + "\n",
		"        kdc = " + dead + "\n",
		"        kdc = " + dead + "\n        kdc = 10.255.255.2:88\n",
		"        kdc = " + live + "\n        kdc = " + live + "\n",
	} {
		p := write(head + kdcs + "    }\n")
		if got, err := ConfPath(p, "EXAMPLE.TEST"); err != nil || got != p {
			t.Errorf("%q: got %q, %v; want the file unchanged", kdcs, got, err)
		}
	}
}

func TestAddKDCs(t *testing.T) {
	for name, text := range map[string]string{
		"no realms section": "[libdefaults]\n",
		"other realm only":  "[realms]\n    OTHER.TEST = {\n    }\n",
		"block without kdc": "[realms]\n    EXAMPLE.TEST = {\n        default_domain = example.test\n    }\n",
		"generated":         GeneratedConf("EXAMPLE.TEST"),
	} {
		got := addKDCs(text, "EXAMPLE.TEST", []string{"dc2:88"})
		if strings.Count(got, "[realms]") != 1 || strings.Count(got, "EXAMPLE.TEST = {") != 1 ||
			!strings.Contains(got, "kdc = dc2:88\n") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}
