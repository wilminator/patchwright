package osdriver

import "testing"

func TestWindowsToIANA(t *testing.T) {
	for in, want := range map[string]string{
		"Pacific Standard Time":   "America/Los_Angeles",
		"W. Europe Standard Time": "Europe/Berlin",
		"Europe/Paris":            "Europe/Paris",
		"Nonsense Time":           "",
		"":                        "",
	} {
		if got := WindowsToIANA(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if cleanZone("America/Chicago\n") != "America/Chicago" || cleanZone("x/y") != "" {
		t.Fatal("cleanZone")
	}
}
