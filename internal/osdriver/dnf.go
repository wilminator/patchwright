package osdriver

// The dnf driver: RHEL 8+, Oracle Linux 8+, Rocky, Alma, Amazon Linux 2023.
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
