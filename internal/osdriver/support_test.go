package osdriver

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSupportFor(t *testing.T) {
	now := day("2026-12-13")
	cases := []struct {
		info      OSInfo
		supported bool
		notice    string // substring of the notice when not supported
	}{
		{OSInfo{Family: "linux", ID: "ubuntu", Version: "24.04", Name: "Ubuntu 24.04.5 LTS"}, true, ""},
		{OSInfo{Family: "linux", ID: "ubuntu", Version: "25.10", Name: "Ubuntu 25.10"}, false, "not one of the operating systems"},
		{OSInfo{Family: "linux", ID: "rocky", Version: "9.6"}, true, ""},
		{OSInfo{Family: "linux", ID: "almalinux", Version: "8.10"}, true, ""},
		{OSInfo{Family: "linux", ID: "almalinux", Version: "9.6"}, true, ""},
		{OSInfo{Family: "linux", ID: "almalinux", Version: "10.1"}, true, ""},
		{OSInfo{Family: "linux", ID: "almalinux", Version: "7.9", Name: "AlmaLinux 7.9"}, false, "not one of"},
		{OSInfo{Family: "linux", ID: "rhel", Version: "7.9"}, true, ""},
		{OSInfo{Family: "linux", ID: "rhel", Version: "6.10", Name: "Red Hat Enterprise Linux 6.10"}, false, "not one of"},
		{OSInfo{Family: "linux", ID: "centos", Version: "7", Name: "CentOS Linux 7"}, false, "support ended 2024-06-30"},
		{OSInfo{Family: "linux", ID: "centos", Version: "9", Name: "CentOS Stream 9"}, true, ""},
		{OSInfo{Family: "linux", ID: "centos", Version: "10", Name: "CentOS Stream 10 (Coughlan)"}, true, ""},
		{OSInfo{Family: "linux", ID: "centos", Version: "8", Name: "CentOS Stream 8"}, false, "support ended 2024-05-31"},
		{OSInfo{Family: "linux", ID: "centos", Version: "8", Name: "CentOS Linux 8"}, false, "support ended 2021-12-31"},
		{OSInfo{Family: "linux", ID: "amzn", Version: "2", Name: "Amazon Linux 2"}, false, "support ended 2026-06-30"},
		{OSInfo{Family: "linux", ID: "amzn", Version: "2018.03"}, false, "support ended 2023-12-31"},
		{OSInfo{Family: "linux", ID: "amzn", Version: "2023"}, true, ""},
		{OSInfo{Family: "linux", ID: "amzn", Version: "2027", Name: "Amazon Linux 2027.0.20261204"}, false, "preview release"},
		{OSInfo{Family: "linux", ID: "fedora", Version: "43"}, false, "not one of"},
		{OSInfo{Family: "linux", ID: "sles", Version: "15.7"}, true, ""},
		{OSInfo{Family: "linux", ID: "opensuse-leap", Version: "16.0", Name: "openSUSE Leap 16.0"}, true, ""},
		{OSInfo{Family: "linux", ID: "opensuse-leap", Version: "15.6", Name: "openSUSE Leap 15.6"}, false, "support ended 2026-04-30"},
		{OSInfo{Family: "linux", ID: "opensuse-leap", Version: "15.5", Name: "openSUSE Leap 15.5"}, false, "not one of"},
		{OSInfo{Family: "linux", ID: "sles", Version: "15.4"}, false, "not one of"},
		{OSInfo{Family: "linux", ID: "linuxmint", Version: "22", IDLike: "ubuntu debian", Name: "Linux Mint 22"}, false, "Linux Mint 22 is not one of"},
		{OSInfo{Family: "windows", ID: "windows", Version: "6.3.9600", Name: "Windows Server 2012 R2 Standard (server)"}, false, "support ended 2026-10-13"},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.14393", Name: "Windows Server 2016 Standard (server)"}, true, ""},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.26100", Name: "Windows Server 2025 Datacenter (server, domain controller)"}, true, ""},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.26100", Name: "Windows 11 Pro 24H2 (client)"}, false, "support ended 2026-10-13"},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.26100", Name: "Windows 11 Enterprise 24H2 (client)"}, true, ""},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.26100", Name: "Windows 11 IoT Enterprise LTSC 2024 (client)"}, true, ""},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.17763", Name: "Windows 10 Pro 1809 (client)"}, false, "not one of"},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.17763", Name: "Windows 10 Enterprise LTSC 2019 (client)"}, true, ""},
		{OSInfo{Family: "windows", ID: "windows", Version: "10.0.18363", Name: "Windows Server, version 1909 (server)"}, false, "not one of"},
	}
	for _, c := range cases {
		got := SupportFor(c.info, now)
		if got.Supported != c.supported || (c.supported && got.Notice != "") || !strings.Contains(got.Notice, c.notice) {
			t.Errorf("SupportFor(%s %s %q) = %+v; want supported=%v notice containing %q", c.info.ID, c.info.Version, c.info.Name, got, c.supported, c.notice)
		}
		if !c.supported && !strings.Contains(got.Notice, "might work") {
			t.Errorf("%s %s: notice does not say it might work: %q", c.info.ID, c.info.Version, got.Notice)
		}
	}
}

// Leap 16.0 is supported through its last day, 2027-10-31.
func TestSupportForLeapEndDate(t *testing.T) {
	leap := OSInfo{Family: "linux", ID: "opensuse-leap", Version: "16.0", Name: "openSUSE Leap 16.0"}
	if !SupportFor(leap, day("2027-10-31").Add(23*time.Hour)).Supported {
		t.Error("Leap 16.0 should be supported on its last day")
	}
	if got := SupportFor(leap, day("2027-11-01")); got.Supported || !strings.Contains(got.Notice, "support ended 2027-10-31") {
		t.Errorf("Leap 16.0 the day after: %+v", got)
	}
}

// A release counts as supported through the last day of its support.
func TestSupportForEndDate(t *testing.T) {
	ws2016 := OSInfo{Family: "windows", ID: "windows", Version: "10.0.14393", Name: "Windows Server 2016 Standard (server)"}
	if !SupportFor(ws2016, day("2027-01-12").Add(23*time.Hour)).Supported {
		t.Error("Server 2016 should be supported on its last day")
	}
	if SupportFor(ws2016, day("2027-01-13")).Supported {
		t.Error("Server 2016 should be unsupported the day after")
	}
}

// The CentOS Stream fixtures are real os-release files: Stream 9 and 10 are
// supported, and the legacy CentOS 7 fixture is not.
func TestSupportForCentOSFixtures(t *testing.T) {
	now := day("2026-12-13")
	for file, want := range map[string]bool{
		"centos-stream-9.os-release":  true,
		"centos-stream-10.os-release": true,
		"centos-7.os-release":         false,
	} {
		raw, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		info, err := ParseOSRelease(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		info.Family = "linux"
		if got := SupportFor(info, now).Supported; got != want {
			t.Errorf("%s: supported = %v, want %v", file, got, want)
		}
	}
}
