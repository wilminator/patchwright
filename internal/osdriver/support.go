package osdriver

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Patchwright is developed and tested against operating systems their vendor
// still supports. Anything else is "it might work": it is managed when the
// tools our patching process uses are there (apt, yum, dnf, zypper, the
// Windows Update Agent), but it carries a warning. SupportFor decides which
// of the two a detected OS is. docs/supported-platforms.md lists the same
// versions; keep the two in step.

// Support is the verdict for one detected OS.
type Support struct {
	Supported bool
	// Notice is the warning shown on the server and in job logs; empty
	// when Supported.
	Notice string
}

// supportEntry is one supported release. end is the last day of the
// vendor's support (paid extended programs count); zero means no date yet.
type supportEntry struct {
	match func(OSInfo) bool
	end   time.Time
	// preview marks a release its vendor has published for evaluation
	// only; it is "might work" until the vendor declares it generally
	// available (then drop the flag).
	preview bool
}

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

// versionIs matches the os-release ID and the VERSION_ID exactly or, with
// a trailing ".", by prefix (major version).
func versionIs(ids []string, versions ...string) func(OSInfo) bool {
	return func(i OSInfo) bool {
		idOK := false
		for _, id := range ids {
			if i.ID == id {
				idOK = true
			}
		}
		if !idOK {
			return false
		}
		for _, v := range versions {
			if i.Version == v || (strings.HasSuffix(v, ".") && strings.HasPrefix(i.Version+".", v)) {
				return true
			}
		}
		return false
	}
}

var linuxSupport = []supportEntry{
	{versionIs([]string{"ubuntu"}, "18.04"), day("2028-05-31"), false}, // ESM (Ubuntu Pro)
	{versionIs([]string{"ubuntu"}, "20.04"), day("2030-04-30"), false}, // ESM
	{versionIs([]string{"ubuntu"}, "22.04"), day("2032-04-30"), false},
	{versionIs([]string{"ubuntu"}, "24.04"), day("2034-04-30"), false},
	{versionIs([]string{"ubuntu"}, "26.04"), day("2036-04-30"), false},
	{versionIs([]string{"debian"}, "11", "11."), day("2031-06-30"), false}, // Freexian ELTS
	{versionIs([]string{"debian"}, "12", "12."), day("2028-06-30"), false},
	{versionIs([]string{"debian"}, "13", "13."), time.Time{}, false},
	{versionIs([]string{"rhel"}, "7."), day("2028-06-30"), false}, // ELS add-on
	{versionIs([]string{"rhel"}, "8", "8.", "9", "9.", "10", "10."), time.Time{}, false},
	{versionIs([]string{"ol"}, "7."), day("2028-06-30"), false}, // Extended Support
	{versionIs([]string{"ol"}, "8", "8.", "9", "9.", "10", "10."), time.Time{}, false},
	{versionIs([]string{"rocky"}, "8", "8.", "9", "9.", "10", "10."), time.Time{}, false},
	{versionIs([]string{"almalinux"}, "8", "8."), day("2029-05-31"), false},
	{versionIs([]string{"almalinux"}, "9", "9."), day("2032-05-31"), false},
	{versionIs([]string{"almalinux"}, "10", "10."), day("2035-05-31"), false},
	{versionIs([]string{"centos"}, "9"), day("2027-05-31"), false},  // Stream 9
	{versionIs([]string{"centos"}, "10"), day("2030-05-31"), false}, // Stream 10
	{versionIs([]string{"amzn"}, "2023"), time.Time{}, false},
	// Amazon Linux 2027: public preview (evaluation only, dnf5); AWS will
	// support it until 2032 once it is generally available.
	{versionIs([]string{"amzn"}, "2027"), day("2032-12-31"), true},
	{versionIs([]string{"fedora"}, "44", "45"), time.Time{}, false},             // the two maintained releases
	{versionIs([]string{"sles", "sles_sap"}, "12.5"), day("2027-10-31"), false}, // LTSS
	{versionIs([]string{"sles", "sles_sap", "sled"}, "15.6", "15.7"), time.Time{}, false},
	{versionIs([]string{"sles", "sles_sap"}, "16.", "16"), time.Time{}, false},
	{versionIs([]string{"opensuse-leap"}, "16.0"), day("2027-10-31"), false}, // 24 months from 2025-10-01
	{func(i OSInfo) bool { return i.ID == "opensuse-tumbleweed" || i.ID == "opensuse-slowroll" }, time.Time{}, false},
	// Past their end: listed so the warning can say when support ended.
	{versionIs([]string{"centos"}, "7"), day("2024-06-30"), false},
	// CentOS 8 used the same os-release ID for the Linux rebuild (ended
	// 2021-12-31) and Stream (ended 2024-05-31); only the name tells them apart.
	{func(i OSInfo) bool { return versionIs([]string{"centos"}, "8")(i) && isCentOSStream(i) }, day("2024-05-31"), false},
	{versionIs([]string{"centos"}, "8"), day("2021-12-31"), false},
	{versionIs([]string{"amzn"}, "2"), day("2026-06-30"), false},
	{versionIs([]string{"amzn"}, "2018.03"), day("2023-12-31"), false}, // Amazon Linux 1
	{versionIs([]string{"opensuse-leap"}, "15.6"), day("2026-04-30"), false},
}

// windowsSupport keys on the build number, whether the host is a server and
// the product name (edition). The first match wins. Entries past their end
// date are listed so the warning can say when support ended.
var windowsSupport = []struct {
	build  int
	server bool
	name   func(string) bool // nil: any edition
	end    time.Time
}{
	{9200, true, nil, day("2026-10-13")},            // Server 2012 (ESU)
	{9600, true, nil, day("2026-10-13")},            // Server 2012 R2 (ESU)
	{14393, true, nil, day("2027-01-12")},           // Server 2016
	{17763, true, nil, day("2029-01-09")},           // Server 2019
	{20348, true, nil, day("2031-10-14")},           // Server 2022
	{26100, true, nil, time.Time{}},                 // Server 2025
	{17763, false, isLTSC, day("2029-01-09")},       // Windows 10 Enterprise LTSC 2019
	{19044, false, isLTSC, day("2032-01-13")},       // Windows 10 LTSC 2021 (IoT until 2032)
	{19045, false, nil, day("2028-10-10")},          // Windows 10 22H2, commercial ESU
	{26100, false, isLTSC, day("2034-10-10")},       // Windows 11 LTSC 2024 (IoT until 2034)
	{26100, false, isEnterprise, day("2027-10-12")}, // Windows 11 24H2 Enterprise/Education
	{26100, false, nil, day("2026-10-13")},          // Windows 11 24H2 Home/Pro
	{26200, false, nil, time.Time{}},                // Windows 11 25H2
}

// isCentOSStream tells CentOS Stream from the old CentOS Linux rebuild.
func isCentOSStream(i OSInfo) bool { return strings.Contains(i.Name, "Stream") }

func isLTSC(name string) bool {
	return strings.Contains(name, "LTSC") || strings.Contains(name, "LTSB")
}
func isEnterprise(name string) bool {
	return strings.Contains(name, "Enterprise") || strings.Contains(name, "Education")
}

// SupportFor returns whether info is an OS version Patchwright is developed
// against, as of now.
func SupportFor(info OSInfo, now time.Time) Support {
	name := info.Name
	if name == "" {
		name = strings.TrimSpace(info.ID + " " + info.Version)
	}
	var end time.Time
	known, preview := false, false
	if info.Family == "windows" {
		parts := strings.Split(info.Version, ".")
		build, _ := strconv.Atoi(parts[len(parts)-1])
		server := !strings.Contains(info.Name, "(client")
		for _, w := range windowsSupport {
			if w.build == build && w.server == server && (w.name == nil || w.name(info.Name)) {
				known, end = true, w.end
				break
			}
		}
	} else {
		for _, e := range linuxSupport {
			if e.match(info) {
				known, end, preview = true, e.end, e.preview
				break
			}
		}
	}
	switch {
	case known && preview:
		return Support{Notice: fmt.Sprintf("%s is a preview release: its vendor offers it for evaluation only, not for production. Patchwright treats it as \"might work\" until it is generally available.", name)}
	case !known:
		return Support{Notice: fmt.Sprintf("%s is not one of the operating systems Patchwright is developed and tested against. It might work, with no guarantee.", name)}
	case !end.IsZero() && !now.Before(end.AddDate(0, 0, 1)):
		return Support{Notice: fmt.Sprintf("%s is no longer supported by its vendor (support ended %s). Patchwright is developed and tested against supported versions; on this one it might work, with no guarantee.", name, end.Format("2006-01-02"))}
	}
	return Support{Supported: true}
}
