package osdriver

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ParseOSRelease parses the contents of /etc/os-release (see os-release(5))
// into an OSInfo. It is a pure function so it can be tested against real
// files captured from every distro, including ones we cannot run in CI.
func ParseOSRelease(content string) (OSInfo, error) {
	vals := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vals[key] = unquote(val)
	}
	if err := sc.Err(); err != nil {
		return OSInfo{}, err
	}
	if vals["ID"] == "" {
		return OSInfo{}, fmt.Errorf("os-release: missing ID")
	}
	return OSInfo{
		Family:  "linux",
		ID:      vals["ID"],
		Version: vals["VERSION_ID"],
		Name:    vals["PRETTY_NAME"],

		IDLike:    vals["ID_LIKE"],
		VariantID: vals["VARIANT_ID"],
	}, nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// ErrImageBased is returned (wrapped) by DriverFor for image-based Linux
// systems: SLE Micro / SL Micro, openSUSE MicroOS / Leap Micro, SLES 16
// "Immutable", Fedora CoreOS / Silverblue / Kinoite / IoT and friends.
//
// Their root filesystem is read-only. Updates are applied by building a new
// snapshot (transactional-update on SUSE, rpm-ostree / bootc on Fedora) that
// only becomes active after a reboot. Running plain zypper or dnf there
// either fails or, worse, changes a throwaway overlay. Our install flow also
// re-scans after installing to see what went in; on these systems nothing
// "goes in" until the reboot, so every update would be reported as failed.
// Supporting them needs a dedicated driver, so for now we refuse clearly.
var ErrImageBased = errors.New("image-based (transactional / ostree) systems are not supported yet")

// Linux distro families. Each family shares a package manager and the
// version rules for choosing between its generations (yum vs dnf).
const (
	famDebian = "debian" // Debian, Ubuntu and derivatives: apt
	famEL     = "el"     // RHEL and rebuilds (CentOS, Oracle, Rocky, Alma): yum on 7, dnf on 8+
	famFedora = "fedora" // Fedora and Fedora-based desktops: dnf (dnf5 on 41+)
	famAmazon = "amzn"   // Amazon Linux: yum on 2, dnf on 2023+
	famSUSE   = "suse"   // SLES, SLED, openSUSE Leap / Tumbleweed: zypper
	famSUSEIB = "suse-image-based"
)

// idFamily maps an os-release ID (or one word of ID_LIKE) to its family.
// Only IDs we have checked are listed; everything else goes through the
// ID_LIKE fallback in DriverFor.
var idFamily = map[string]string{
	"debian": famDebian,
	"ubuntu": famDebian,

	"rhel":      famEL,
	"centos":    famEL, // CentOS Linux 7 and CentOS Stream 9/10 share this ID
	"ol":        famEL, // Oracle Linux
	"rocky":     famEL,
	"almalinux": famEL,

	"fedora": famFedora,

	"amzn": famAmazon,

	"sles":                famSUSE,
	"sled":                famSUSE, // SUSE Linux Enterprise Desktop
	"sles_sap":            famSUSE, // some SLES for SAP 12 images
	"opensuse":            famSUSE, // appears in ID_LIKE ("suse opensuse")
	"opensuse-leap":       famSUSE,
	"opensuse-tumbleweed": famSUSE,
	"opensuse-slowroll":   famSUSE,
	"suse":                famSUSE, // appears in ID_LIKE

	"sle-micro":           famSUSEIB, // SLE Micro 5.x
	"sl-micro":            famSUSEIB, // SUSE Linux Micro 6.x
	"opensuse-microos":    famSUSEIB,
	"opensuse-leap-micro": famSUSEIB,
}

// fedoraImageVariants are Fedora VARIANT_IDs that boot from an ostree or
// bootc image rather than a dnf-managed root. Fedora's atomic desktops
// spin out new names often ("sway-atomic", "cosmic-atomic"), so any
// VARIANT_ID ending in "-atomic" counts too.
var fedoraImageVariants = map[string]bool{
	"coreos": true, "silverblue": true, "kinoite": true, "iot": true,
	"sericea": true, "onyx": true, "atomic": true,
}

// familyFor returns the family of info: by ID when we know it, otherwise
// the first word of ID_LIKE we know. ID_LIKE lists parents closest first,
// so "rhel centos fedora" makes an unknown rebuild an EL system (with the
// yum-on-7 rule) rather than a Fedora one.
func familyFor(info OSInfo) string {
	if f, ok := idFamily[info.ID]; ok {
		return f
	}
	for _, like := range strings.Fields(info.IDLike) {
		if f, ok := idFamily[like]; ok {
			if f == famSUSEIB {
				// A derivative of a Micro product is still a SUSE system;
				// whether it is image-based is decided by VARIANT_ID.
				f = famSUSE
			}
			return f
		}
	}
	return ""
}

// isImageBased reports whether VARIANT_ID marks an image-based variant of
// an otherwise package-managed family: SLES 16 "Immutable" has ID=sles but
// VARIANT_ID="transactional" (or "server-sap-transactional").
func isImageBased(fam, variant string) bool {
	switch fam {
	case famSUSEIB:
		return true
	case famSUSE:
		return strings.Contains(variant, "transactional")
	case famFedora:
		return fedoraImageVariants[variant] || strings.HasSuffix(variant, "-atomic")
	}
	return false
}

// DriverFor picks the package-manager driver name for a Linux distro.
//
// The rules, and why:
//
//   - Debian/Ubuntu family: always apt.
//   - Enterprise Linux (RHEL, CentOS, Oracle, Rocky, Alma and anything whose
//     ID_LIKE says rhel/centos): yum on major version 7, dnf on 8 and later
//     (RHEL 10 still ships dnf 4). Releases older than 7 also get yum: they
//     are out of support, which SupportFor reports, but yum is there.
//   - Fedora: dnf. Fedora 41+ ships dnf5, which the dnf driver also handles
//     (it keeps the check-update / updateinfo aliases and output shapes; see
//     rpm.go). Fedora has no LTS: only the two newest releases get updates.
//   - Amazon Linux: yum on 1 (VERSION_ID 2011.09-2018.03) and 2, dnf on 2023
//     and later. Amazon Linux 1 is out of support (SupportFor warns).
//   - SUSE (SLES 12/15/16, SLED, openSUSE Leap/Tumbleweed): zypper.
//   - Image-based variants (SLE Micro, MicroOS, Fedora CoreOS/Silverblue,
//     SLES 16 Immutable) return ErrImageBased; see its comment.
//
// Unknown IDs fall back to ID_LIKE (see familyFor), so for example Linux
// Mint ("ubuntu debian"), EuroLinux or Virtuozzo ("rhel fedora") work.
func DriverFor(info OSInfo) (string, error) {
	fam := familyFor(info)
	if isImageBased(fam, info.VariantID) {
		return "", fmt.Errorf("%s %s (variant %q): %w", info.ID, info.Version, info.VariantID, ErrImageBased)
	}
	major, _, _ := strings.Cut(info.Version, ".")
	n, numErr := strconv.Atoi(major)
	switch fam {
	case famDebian:
		return "apt", nil
	case famSUSE:
		return "zypper", nil
	case famFedora:
		return "dnf", nil
	case famEL:
		switch {
		case numErr != nil:
			// CentOS Stream and every EL release set VERSION_ID, so a
			// missing one means we are not looking at what we think.
		case n <= 7: // 6 and older are past support but still have yum
			return "yum", nil
		case n >= 8:
			return "dnf", nil
		}
	case famAmazon:
		switch {
		case numErr != nil:
		case n == 2, n >= 2011 && n <= 2018: // Amazon Linux 2, and Amazon Linux 1 (2011.09-2018.03)
			return "yum", nil
		case n >= 2022: // AL2022 was the preview name of AL2023
			return "dnf", nil
		}
	}
	return "", fmt.Errorf("unsupported distro %q %q (ID_LIKE %q)", info.ID, info.Version, info.IDLike)
}
