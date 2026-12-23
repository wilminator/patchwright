package osdriver

// rpm.go holds what every RPM-based distro shares: the installed-package
// inventory (rpm -qa), version comparison, parsing of dnf/yum output, and
// the rpmDriver type that implements both the "dnf" and "yum" drivers.
//
// dnf (RHEL 8+, Oracle 8+, Rocky, Alma, Amazon Linux 2023) is a rewrite of
// yum (RHEL/CentOS/Oracle 7, Amazon Linux 2) that kept almost the same
// command line and output format, so one implementation parameterized by
// rpmFlavor covers both. zypper reuses only the inventory part.
//
// dnf5 (Fedora 41 and later; RHEL 10 and its rebuilds still ship dnf 4) is
// a second rewrite, in C++. It is installed as "dnf", so the dnf driver
// runs it unchanged. What we rely on, checked against the dnf5 sources:
//
//   - "check-update" is a compatibility alias for "check-upgrade". It still
//     exits 100 when updates exist, and prints the same "name.arch  evr
//     repo" table, but under an "Upgrades" heading line and with an
//     "Obsoleting packages" section after it. rpmParseCheckUpdate ignores
//     the heading and stops at the obsoletes section.
//   - "updateinfo" is an alias for "advisory", and "list --updates" still
//     means "advisories for packages that have an update". The table gains
//     a header row and puts the type in its own column
//     ("FEDORA-2026-... security Important kernel-6.17.9-300.fc44.x86_64
//     2026-12-02 02:03:11"); rpmParseUpdateinfo handles both layouts.
//   - "needs-restarting" (dnf5-plugins) accepts -r for compatibility and
//     prints the same "  * package" lines with exit code 1 when a reboot is
//     needed. Without the plugin dnf5 rejects the command, which the
//     "--help" probe turns into the kernel-comparison fallback.
//   - "upgrade --security" works as before.

import (
	"bufio"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// rpmInventoryScript lists installed packages one per line, tab separated.
// %{EPOCH} prints "(none)" for packages without an epoch. rpm expands the
// \t and \n escapes itself, so they are safe inside single quotes.
const rpmInventoryScript = `rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'`

// rpmInventory runs rpmInventoryScript on the target and parses it.
func rpmInventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	res, err := linuxRun(ctx, t, rpmInventoryScript, false, 0)
	if err != nil {
		return nil, fmt.Errorf("rpm inventory: %w", err)
	}
	return rpmParseInventory(string(res.Stdout)), nil
}

// rpmParseInventory parses rpmInventoryScript output.
//
// The version string is written as dnf and yum print it: "epoch:version-release"
// when the epoch is set, plain "version-release" otherwise. Keeping the
// same format means inventory and update lists compare directly.
// gpg-pubkey entries are imported signing keys, not software, so we skip them.
func rpmParseInventory(out string) []model.Package {
	var pkgs []model.Package
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(strings.TrimRight(sc.Text(), "\r"), "\t")
		if len(f) != 5 || f[0] == "gpg-pubkey" {
			continue
		}
		pkgs = append(pkgs, model.Package{
			Name:    f[0],
			Version: rpmEVR(f[1], f[2], f[3]),
			Arch:    f[4],
			Source:  "rpm",
		})
	}
	return pkgs
}

// rpmEVR formats epoch/version/release the way dnf prints them.
func rpmEVR(epoch, version, release string) string {
	v := version + "-" + release
	if epoch != "" && epoch != "(none)" && epoch != "0" {
		v = epoch + ":" + v
	}
	return v
}

// rpmNewest maps "name\x00arch" to the newest installed version. Several
// versions of one package can be installed at once (kernels are
// "installonly"), and the newest is the one an update replaces.
func rpmNewest(pkgs []model.Package) map[string]string {
	m := map[string]string{}
	for _, p := range pkgs {
		k := p.Name + "\x00" + p.Arch
		if cur, ok := m[k]; !ok || rpmCompareEVR(p.Version, cur) > 0 {
			m[k] = p.Version
		}
	}
	return m
}

// rpmCompareEVR compares two "[epoch:]version-release" strings like rpm
// does: epoch first (numerically), then version, then release, each with
// rpmVerCmp. Returns -1, 0 or 1.
func rpmCompareEVR(a, b string) int {
	ea, va, ra := rpmSplitEVR(a)
	eb, vb, rb := rpmSplitEVR(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := rpmVerCmp(va, vb); c != 0 {
		return c
	}
	return rpmVerCmp(ra, rb)
}

func rpmSplitEVR(s string) (epoch int, version, release string) {
	if e, rest, ok := strings.Cut(s, ":"); ok {
		epoch, _ = strconv.Atoi(e)
		s = rest
	}
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return epoch, s[:i], s[i+1:]
	}
	return epoch, s, ""
}

// rpmVerCmp is a Go port of rpm's rpmvercmp(): split both strings into
// runs of digits or letters (anything else is a separator), compare runs
// pairwise. Digit runs compare numerically and beat letter runs; "~" sorts
// before everything, even the end of the string (so 1.0~rc1 < 1.0).
func rpmVerCmp(a, b string) int {
	if a == b {
		return 0
	}
	isAlnum := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for len(a) > 0 || len(b) > 0 {
		for len(a) > 0 && !isAlnum(a[0]) && a[0] != '~' {
			a = a[1:]
		}
		for len(b) > 0 && !isAlnum(b[0]) && b[0] != '~' {
			b = b[1:]
		}
		// Tilde handling.
		if len(a) > 0 && a[0] == '~' || len(b) > 0 && b[0] == '~' {
			if len(a) == 0 || a[0] != '~' {
				return 1
			}
			if len(b) == 0 || b[0] != '~' {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if len(a) == 0 || len(b) == 0 {
			break
		}
		digits := isDigit(a[0])
		take := func(s string) (string, string) {
			i := 0
			for i < len(s) && isAlnum(s[i]) && isDigit(s[i]) == digits {
				i++
			}
			return s[:i], s[i:]
		}
		var sa, sb string
		sa, a = take(a)
		sb, b = take(b)
		if sb == "" {
			// Different kinds of segment: numeric is newer.
			if digits {
				return 1
			}
			return -1
		}
		if digits {
			sa = strings.TrimLeft(sa, "0")
			sb = strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				if len(sa) > len(sb) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return -1
	}
	return 1
}

// rpmSplitNameArch splits "openssl-libs.x86_64" at the last dot.
func rpmSplitNameArch(s string) (name, arch string, ok bool) {
	i := strings.LastIndexByte(s, '.')
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// rpmSplitNEVRA splits "openssl-libs-1:3.0.7-27.el9.x86_64" (the format
// updateinfo prints) into name, "epoch:version-release" and arch. Package
// names may contain dashes, so we peel from the right: arch after the last
// dot, release after the last dash, version after the next dash.
func rpmSplitNEVRA(s string) (name, evr, arch string, ok bool) {
	nevr, arch, ok := rpmSplitNameArch(s)
	if !ok {
		return "", "", "", false
	}
	r := strings.LastIndexByte(nevr, '-')
	if r <= 0 {
		return "", "", "", false
	}
	v := strings.LastIndexByte(nevr[:r], '-')
	if v <= 0 {
		return "", "", "", false
	}
	return nevr[:v], nevr[v+1:], arch, true
}

// rpmParseCheckUpdate parses `dnf check-update` / `yum check-update`:
//
//	kernel.x86_64          5.14.0-427.13.1.el9_4      baseos
//
// yum on EL7 wraps long names onto their own line, with the version and
// repo on the next line; we glue those back together. Everything after the
// "Obsoleting Packages" heading (dnf5: "Obsoleting packages") repeats or
// replaces packages already listed, so we stop there. dnf5's "Upgrades"
// heading looks like a wrapped name but is followed by a full three-column
// line, so it is dropped. Lines that are not "name.arch version repo" (metadata notices,
// "Security: ..." hints) are skipped.
func rpmParseCheckUpdate(out string) []model.Update {
	var ups []model.Update
	pending := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Obsoleting") {
			break
		}
		f := strings.Fields(line)
		if len(f) == 1 && !strings.HasPrefix(line, " ") {
			pending = f[0]
			continue
		}
		if pending != "" && len(f) == 2 {
			f = append([]string{pending}, f...)
		}
		pending = ""
		if len(f) != 3 || !strings.Contains(f[1], "-") {
			continue
		}
		name, arch, ok := rpmSplitNameArch(f[0])
		if !ok {
			continue
		}
		ups = append(ups, model.Update{
			Name:         name,
			Arch:         arch,
			NewVersion:   f[1],
			RebootLikely: linuxRebootLikely(name),
		})
	}
	return ups
}

// rpmAdvisory is one security advisory entry for one package.
type rpmAdvisory struct {
	ID       string // RHSA-2024:2394, ALAS2-2024-2500, ELSA-..., ALSA-...
	Severity string // normalized: Critical | Important | Moderate | Low | ""
}

// rpmParseUpdateinfo parses `dnf updateinfo list` / `yum updateinfo list
// security` output into a map keyed by "name\x00arch". Only security
// advisories are kept; when several cover one package the most severe wins.
//
// Formats handled:
//
//	RHSA-2024:2394 Important/Sec. kernel-5.14.0-427.13.1.el9_4.x86_64   (dnf4, yum)
//	ALAS2-2024-2500 medium/Sec.   openssl-libs-1:1.0.2k-24.amzn2.x86_64 (Amazon Linux 2)
//	FEDORA-2024-1 security Moderate pkg-1.0-1.fc40.x86_64 2024-...      (dnf5)
//
// Bugfix/enhancement lines, dnf5's "Name Type Severity ..." header row and
// yum's "updateinfo list done" footer fall out naturally because their
// second column is not a security marker. Fedora often leaves severity
// unset (dnf5 prints "None"); those updates are still security, just with
// an empty Severity.
func rpmParseUpdateinfo(out string) map[string]rpmAdvisory {
	m := map[string]rpmAdvisory{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		var sev, nevra string
		switch {
		case f[1] == "Sec." || strings.HasSuffix(f[1], "/Sec."):
			sev, nevra = strings.TrimSuffix(f[1], "/Sec."), f[2]
		case f[1] == "security" && len(f) >= 4:
			sev, nevra = f[2], f[3]
		default:
			continue
		}
		name, _, arch, ok := rpmSplitNEVRA(nevra)
		if !ok {
			continue
		}
		adv := rpmAdvisory{ID: f[0], Severity: linuxSeverity(sev)}
		k := name + "\x00" + arch
		if cur, ok := m[k]; !ok || linuxSeverityRank(adv.Severity) > linuxSeverityRank(cur.Severity) {
			m[k] = adv
		}
	}
	return m
}

// rpmParseNeedsRestarting pulls the "  * kernel" reason lines out of
// `needs-restarting -r` output.
func rpmParseNeedsRestarting(out string) []string {
	var reasons []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if r, ok := strings.CutPrefix(line, "* "); ok {
			reasons = append(reasons, strings.TrimSpace(r))
		}
	}
	return reasons
}

// rpmKernelScript prints the running kernel, then "INSTALLTIME VERSION-RELEASE.ARCH"
// for every installed kernel package. EL8+ splits the kernel into
// kernel-core; EL7 and Amazon Linux 2 have just "kernel". rpm prints
// "package X is not installed" for the missing one, which the parser skips.
const rpmKernelScript = `uname -r; rpm -q --qf '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n' kernel kernel-core 2>/dev/null; true`

// rpmParseKernelCheck decides from rpmKernelScript output whether the
// newest-installed kernel differs from the running one. That is how we
// detect a pending kernel reboot when needs-restarting is not installed.
func rpmParseKernelCheck(out string) (running, newest string, reboot bool) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 {
		return "", "", false
	}
	running = strings.TrimSpace(lines[0])
	var bestTime int64 = -1
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		ts, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if ts > bestTime {
			bestTime, newest = ts, f[1]
		}
	}
	return running, newest, newest != "" && newest != running
}

// rpmFlavor captures the few differences between dnf and yum.
type rpmFlavor struct {
	name string // driver name and binary: "dnf" or "yum"
	// updateinfo lists security advisories for pending updates.
	updateinfo string
	// needsRestarting runs needs-restarting -r, or exits 127 if the tool
	// is not installed. dnf ships it as a plugin (dnf-plugins-core), yum as
	// a separate binary (yum-utils).
	needsRestarting string
	upgradeAll      string // install everything
	upgradeSecurity string // install security updates only
	upgradeNamed    string // prefix; package names are appended
}

// rpmDriver implements Driver for dnf and yum.
type rpmDriver struct{ f rpmFlavor }

func (d rpmDriver) Name() string { return d.f.name }

func (d rpmDriver) Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	return rpmInventory(ctx, t)
}

// AvailableUpdates runs check-update (exit 100 means "updates available",
// 0 means none), enriches each update with security data from updateinfo,
// and fills CurrentVersion from the rpm database.
//
// check-update runs with Sudo so it refreshes the system metadata cache
// rather than a per-user one. updateinfo failures are tolerated: CentOS 7
// mirrors publish no updateinfo at all, and the updates are still real.
func (d rpmDriver) AvailableUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	res, err := linuxRun(ctx, t, d.f.name+" -q check-update"+releaseverArg(ctx), true, 0, 100)
	if err != nil {
		return nil, fmt.Errorf("%s check-update: %w", d.f.name, err)
	}
	ups := rpmParseCheckUpdate(string(res.Stdout))
	if len(ups) == 0 {
		return nil, nil
	}
	var advs map[string]rpmAdvisory
	if r, err := linuxRun(ctx, t, d.f.updateinfo+releaseverArg(ctx), true, 0); err == nil {
		advs = rpmParseUpdateinfo(string(r.Stdout))
	}
	inv, err := rpmInventory(ctx, t)
	if err != nil {
		return nil, err
	}
	cur := rpmNewest(inv)
	for i := range ups {
		k := ups[i].Name + "\x00" + ups[i].Arch
		ups[i].CurrentVersion = cur[k]
		if a, ok := advs[k]; ok {
			ups[i].Security = true
			ups[i].Severity = a.Severity
			ups[i].Advisory = a.ID
		}
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i].Name < ups[j].Name })
	return ups, nil
}

// Install upgrades everything, the security subset, or named packages.
// -y answers the confirmation prompt; dnf/yum never ask anything else.
func (d rpmDriver) Install(ctx context.Context, t transport.Transport, p model.InstallParams) (InstallResult, error) {
	return linuxInstall(ctx, t, d, p, func(ctx context.Context, t transport.Transport, sel []model.Update) error {
		script := d.f.upgradeAll + releaseverArg(ctx)
		switch {
		case len(p.Packages) > 0:
			// Pass exactly the selected name.arch values so a
			// security-only + named install never widens its scope.
			script = d.f.upgradeNamed + releaseverArg(ctx)
			for _, u := range sel {
				script += " " + linuxQuote(u.Name+"."+u.Arch)
			}
		case p.SecurityOnly:
			script = d.f.upgradeSecurity + releaseverArg(ctx)
		}
		_, err := linuxRunTo(ctx, t, script, true, linuxProgressWriter(ctx, d.f.name, len(sel)), 0)
		return err
	})
}

// RebootRequired asks needs-restarting -r (exit 1 = reboot needed). If the
// tool is missing or too old to know -r, fall back to comparing the running
// kernel with the newest installed one.
func (d rpmDriver) RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error) {
	res, err := linuxRun(ctx, t, d.f.needsRestarting, false, 0, 1, 2, 127)
	if err != nil {
		return false, nil, err
	}
	switch res.ExitCode {
	case 0:
		return false, nil, nil
	case 1:
		reasons := rpmParseNeedsRestarting(string(res.Stdout))
		if len(reasons) == 0 {
			reasons = []string{"needs-restarting -r"}
		}
		return true, reasons, nil
	}
	res, err = linuxRun(ctx, t, rpmKernelScript, false, 0)
	if err != nil {
		return false, nil, err
	}
	running, newest, reboot := rpmParseKernelCheck(string(res.Stdout))
	if !reboot {
		return false, nil, nil
	}
	return true, []string{fmt.Sprintf("kernel %s installed, running %s", newest, running)}, nil
}

func (d rpmDriver) Reboot(ctx context.Context, t transport.Transport) error {
	return linuxReboot(ctx, t)
}

// CompareRPM compares two "[epoch:]version-release" strings the way rpm
// does. A missing epoch is 0. It returns -1, 0 or 1.
func CompareRPM(a, b string) int { return rpmCompareEVR(a, b) }
