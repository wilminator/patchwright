package cveindex

import "testing"

func TestUbuntuEcosystem(t *testing.T) {
	for in, want := range map[string]string{"24.04": "Ubuntu:24.04:LTS", "22.04": "Ubuntu:22.04:LTS", "25.10": "Ubuntu:25.10", "25.04": "Ubuntu:25.04"} {
		if got := UbuntuEcosystem(in); got != want {
			t.Errorf("%s: %s want %s", in, got, want)
		}
	}
}

func TestRecordURL(t *testing.T) {
	u, ok := recordURL("B", "CVE-2021-44228")
	if !ok || u != "B/2021/44xxx/CVE-2021-44228.json" {
		t.Fatal(u)
	}
	u, _ = recordURL("B", "CVE-2024-3094")
	if u != "B/2024/3xxx/CVE-2024-3094.json" {
		t.Fatal(u)
	}
	if _, ok := recordURL("B", "bogus"); ok {
		t.Fatal("bogus accepted")
	}
}
