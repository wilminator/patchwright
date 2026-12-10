package osdriver

// The yum driver: CentOS/RHEL/Oracle Linux 7 and Amazon Linux 2.
// All logic lives in rpm.go; this file only states the yum command lines.
//
// Security metadata differs by vendor: RHEL 7, Oracle 7 and Amazon Linux 2
// (ALAS) publish updateinfo, so "updateinfo list security" and
// "--security" work. CentOS 7 mirrors publish none, so on CentOS every
// update shows Security=false and a security-only install installs nothing.

func init() {
	Register(rpmDriver{f: rpmFlavor{
		name:            "yum",
		updateinfo:      "yum -q updateinfo list security",
		needsRestarting: "command -v needs-restarting >/dev/null 2>&1 || exit 127\nneeds-restarting -r",
		upgradeAll:      "yum -y update",
		upgradeSecurity: "yum -y --security update",
		upgradeNamed:    "yum -y update",
	}})
}
