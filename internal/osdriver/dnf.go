package osdriver

// The dnf driver: RHEL / Oracle Linux / Rocky / AlmaLinux / CentOS Stream
// 8 and later (including 10), Amazon Linux 2023 and Fedora. Fedora 41+
// ships dnf5 under the same name; the commands below work on both dnf 4 and
// dnf5 (see the dnf5 notes at the top of rpm.go).
// All logic lives in rpm.go; this file only states the dnf command lines.

func init() {
	Register(rpmDriver{f: rpmFlavor{
		name: "dnf",
		// --updates restricts advisories to ones that fix a pending update.
		updateinfo: "dnf -q updateinfo list --updates",
		// Without dnf-plugins-core, "dnf needs-restarting" fails with exit
		// 1, the same code as "reboot needed", so probe for it first.
		needsRestarting: "dnf needs-restarting --help >/dev/null 2>&1 || exit 127\ndnf -q needs-restarting -r",
		upgradeAll:      "dnf -y upgrade",
		upgradeSecurity: "dnf -y upgrade --security",
		upgradeNamed:    "dnf -y upgrade",
	}})
}
