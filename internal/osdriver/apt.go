package osdriver

// The apt driver: Ubuntu (18.04 ESM, 20.04, 22.04, 24.04, 26.04), Debian
// (11, 12, 13) and their derivatives (picked via ID_LIKE). apt-get's
// command line and simulate output have not changed in a way that matters
// to us across these releases, so there is no per-version branching.

import (
	"bufio"
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

func init() { Register(aptDriver{}) }

// aptDriver implements Driver with dpkg-query and apt-get.
type aptDriver struct{}

func (aptDriver) Name() string { return "apt" }

// aptInventoryScript prints one tab-separated line per package.
// db:Status-Abbrev is "ii " for installed packages; "rc" means removed with
// config files left behind, which we must not report as installed.
// dpkg-query expands \t and \n itself.
const aptInventoryScript = `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'`

// aptEnv makes apt and dpkg fully non-interactive:
//   - DEBIAN_FRONTEND=noninteractive: debconf never prompts.
//   - NEEDRESTART_MODE=a: Ubuntu 22.04+ needrestart otherwise opens a
//     "restart services?" dialog; "a" restarts them automatically, as
//     unattended-upgrades does.
//
// It is exported inside the script, not by the transport, because sudo
// resets the environment.
const aptEnv = "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a\n"

// aptOpts are passed to every apt-get that changes the system.
//   - force-confdef/force-confold: when a package ships a new version of a
//     config file the admin edited, keep the admin's file instead of asking.
//   - Lock::Timeout: wait up to 30 minutes for unattended-upgrades or another
//     apt run to release the dpkg lock instead of failing at once. A large
//     unattended upgrade on a small server takes well over 5 minutes.
const aptOpts = "-o APT::Status-Fd=1 -o DPkg::Lock::Timeout=1800 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"

func (aptDriver) Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	res, err := linuxRun(ctx, t, aptInventoryScript, false, 0)
	if err != nil {
		return nil, fmt.Errorf("dpkg inventory: %w", err)
	}
	return aptParseInventory(string(res.Stdout)), nil
}

// aptParseInventory parses aptInventoryScript output, keeping installed
// ("ii") packages only.
func aptParseInventory(out string) []model.Package {
	var pkgs []model.Package
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 4 || strings.TrimSpace(f[3]) != "ii" {
			continue
		}
		pkgs = append(pkgs, model.Package{Name: f[0], Version: f[1], Arch: f[2], Source: "dpkg"})
	}
	return pkgs
}

// AvailableUpdates refreshes the package lists, then asks apt to simulate a
// dist-upgrade. Simulation (-s) changes nothing and works without root;
// it prints one "Inst" line for every package it would install or upgrade.
// We use dist-upgrade rather than upgrade because only dist-upgrade will
// pull in new packages, which is how Ubuntu delivers new kernels.
func (aptDriver) AvailableUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	if _, err := linuxRun(ctx, t, aptEnv+"apt-get -q update -o DPkg::Lock::Timeout=1800", true, 0); err != nil {
		return nil, fmt.Errorf("apt-get update: %w", err)
	}
	res, err := linuxRun(ctx, t, "apt-get -s -o Debug::NoLocking=1 dist-upgrade", false, 0)
	if err != nil {
		return nil, fmt.Errorf("apt-get -s dist-upgrade: %w", err)
	}
	return aptParseSimulate(string(res.Stdout)), nil
}

// aptParseSimulate parses the "Inst" lines of `apt-get -s dist-upgrade`:
//
//	Inst libssl3t64 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
//	Inst linux-image-6.8.0-51-generic (6.8.0-51.52 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
//
// "[old]" is absent for newly installed packages. Inside the parentheses
// come the new version, the comma-separated origins (archive "label:release/suite")
// and the [arch]. An update is security when any origin is a security
// archive (see aptOriginIsSecurity). Ubuntu publishes most security fixes
// to both -updates and -security, so we check every origin, not just the
// first.
func aptParseSimulate(out string) []model.Update {
	var ups []model.Update
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "Inst ")
		if !ok {
			continue
		}
		name, rest, _ := strings.Cut(rest, " ")
		u := model.Update{Name: name, RebootLikely: linuxRebootLikely(name)}
		if strings.HasPrefix(rest, "[") {
			if end := strings.IndexByte(rest, ']'); end > 0 {
				u.CurrentVersion = rest[1:end]
				rest = strings.TrimSpace(rest[end+1:])
			}
		}
		open := strings.IndexByte(rest, '(')
		closeIdx := strings.IndexByte(rest, ')')
		if open < 0 || closeIdx < open {
			continue
		}
		inner := rest[open+1 : closeIdx]
		if i := strings.LastIndexByte(inner, '['); i >= 0 {
			u.Arch = strings.Trim(inner[i:], "[] ")
			inner = inner[:i]
		}
		version, origins, _ := strings.Cut(strings.TrimSpace(inner), " ")
		u.NewVersion = version
		for _, o := range strings.Split(origins, ",") {
			if aptOriginIsSecurity(o) {
				u.Security = true
			}
		}
		ups = append(ups, u)
	}
	sort.SliceStable(ups, func(i, j int) bool { return ups[i].Name < ups[j].Name })
	return ups
}

// aptOriginIsSecurity reports whether one origin from apt-get -s output,
// "Label:Version/Suite" such as "Debian-Security:12/stable-security", is a
// security archive. The rules, per distro:
//
//   - Ubuntu: suites "<codename>-security" (noble-security). Ubuntu Pro /
//     ESM on 18.04 and 20.04 adds "UbuntuESM:18.04/bionic-infra-security"
//     and "UbuntuESMApps:18.04/bionic-apps-security": same suffix.
//   - Debian 11, 12, 13: security.debian.org's suite is
//     "<codename>-security" (bullseye-security, bookworm-security,
//     trixie-security). apt prints the Release file's Suite, which is the
//     alias "stable-security" / "oldstable-security" /
//     "oldoldstable-security", still ending in -security. Debian LTS (12
//     since June 2026) publishes into that same archive, so LTS fixes count.
//   - Debian 10 and older used "buster/updates", where only the label
//     "Debian-Security" gives it away, so the label is checked too.
//   - Freexian's paid Extended LTS (Debian 11 since September 2026)
//     publishes from its own archive with suites like "bullseye-lts". ELTS
//     only ships security fixes, so a "-lts" suite counts.
//
// Everything else ("-updates", point releases, backports) is not security,
// even if a point release happens to carry the same fix: in that case the
// -security origin is listed too and wins.
func aptOriginIsSecurity(origin string) bool {
	origin = strings.TrimSpace(origin)
	label, rest, _ := strings.Cut(origin, ":")
	suite := rest
	if i := strings.LastIndexByte(rest, '/'); i >= 0 {
		suite = rest[i+1:]
	}
	suite = strings.ToLower(suite)
	return strings.HasSuffix(suite, "-security") ||
		strings.HasSuffix(suite, "-lts") ||
		strings.EqualFold(label, "Debian-Security")
}

// Install applies updates.
//
//   - Everything: `apt-get dist-upgrade`, matching what the scan simulated.
//   - Security-only or named: `apt-get install --only-upgrade <names>` for
//     the selected packages that are already installed. --only-upgrade
//     guarantees a patch run never installs new software; new packages the
//     upgrade needs (e.g. the next linux-image pulled in by linux-generic)
//     still come in as dependencies.
func (d aptDriver) Install(ctx context.Context, t transport.Transport, p model.InstallParams) (InstallResult, error) {
	return linuxInstall(ctx, t, d, p, func(ctx context.Context, t transport.Transport, sel []model.Update) error {
		script := aptEnv + "apt-get -y -q " + aptOpts + " dist-upgrade"
		if len(p.Packages) > 0 || p.SecurityOnly {
			var names []string
			for _, u := range sel {
				if u.CurrentVersion != "" {
					names = append(names, linuxQuote(u.Name))
				}
			}
			if len(names) == 0 {
				return nil
			}
			script = aptEnv + "apt-get -y -q " + aptOpts + " install --only-upgrade " + strings.Join(names, " ")
		}
		_, err := linuxRunTo(ctx, t, script, true, linuxProgressWriter(ctx, "apt", len(sel)), 0)
		return err
	})
}

// aptRebootScript checks the flag file Ubuntu's update-notifier maintains
// (packages' postinst scripts touch /var/run/reboot-required and list
// themselves in reboot-required.pkgs). Debian does not always ship that
// helper, so when the file is absent we also compare the running kernel
// with the newest /boot/vmlinuz-*.
const aptRebootScript = `if [ -f /var/run/reboot-required ]; then
  echo reboot-required
  cat /var/run/reboot-required.pkgs 2>/dev/null
  exit 0
fi
echo "running $(uname -r)"
ls /boot/vmlinuz-* 2>/dev/null | sed 's|^/boot/vmlinuz-||' | sort -V | tail -n 1 | sed 's/^/latest /'`

// aptParseReboot interprets aptRebootScript output.
func aptParseReboot(out string) (bool, []string) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > 0 && lines[0] == "reboot-required" {
		var reasons []string
		seen := map[string]bool{}
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if l != "" && !seen[l] {
				seen[l] = true
				reasons = append(reasons, l)
			}
		}
		if len(reasons) == 0 {
			reasons = []string{"/var/run/reboot-required"}
		}
		return true, reasons
	}
	var running, latest string
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "running "); ok {
			running = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "latest "); ok {
			latest = strings.TrimSpace(v)
		}
	}
	if running != "" && latest != "" && running != latest {
		return true, []string{fmt.Sprintf("kernel %s installed, running %s", latest, running)}
	}
	return false, nil
}

func (aptDriver) RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error) {
	res, err := linuxRun(ctx, t, aptRebootScript, false, 0)
	if err != nil {
		return false, nil, err
	}
	reboot, reasons := aptParseReboot(string(res.Stdout))
	return reboot, reasons, nil
}

func (aptDriver) Reboot(ctx context.Context, t transport.Transport) error {
	return linuxReboot(ctx, t)
}
