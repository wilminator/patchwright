package osdriver

// The zypper driver: SLES 12 SP5 / 15 SPx / 16, SLED, openSUSE Leap 15/16
// and Tumbleweed. We have no SUSE machine in CI, so every parser here is
// tested against captured output in testdata/.
//
// Differences between releases that matter here:
//
//   - SLES 12 SP5 ships zypper 1.13: list-updates has no edition-old
//     attribute (we read the installed version from rpm instead), and
//     depending on its maintenance level may lack the "needs-rebooting"
//     subcommand (zypRebootScript then falls back to the /run/reboot-needed
//     flag file). SLES 15 and 16 have both.
//   - The XML schema, list-patches --category security, info -t patch and
//     the exit codes are the same on 12, 15 and 16.
//   - Image-based SUSE products (SLE Micro, SL Micro, SLES 16 Immutable,
//     MicroOS) must use transactional-update instead; DriverFor refuses
//     them with ErrImageBased, so this driver never runs there.

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

func init() { Register(zypperDriver{}) }

// zypperDriver implements Driver with zypper and rpm.
type zypperDriver struct{}

func (zypperDriver) Name() string { return "zypper" }

// zypper exit codes (see zypper(8), "EXIT CODES"). 0-99 are errors except
// 0 itself; 100+ are informational and mean the command worked:
//
//	100 updates/patches needed   101 security patches needed
//	102 reboot needed            103 zypper updated itself, run again
//	104 a named package was not found  106 some repos skipped (refresh failed)
const (
	zypExitRebootNeeded  = 102
	zypExitRestartZypper = 103
)

var zypOK = []int{0, 100, 101, 102, 103, 104, 106}

// zypBase is the prefix for every zypper call: never prompt, emit XML
// (-x) where the subcommand supports it.
const zypBase = "zypper --non-interactive "

func (zypperDriver) Inventory(ctx context.Context, t transport.Transport) ([]model.Package, error) {
	return rpmInventory(ctx, t)
}

// zypXMLUpdate is one <update> element from list-updates or list-patches.
type zypXMLUpdate struct {
	Kind       string `xml:"kind,attr"`
	Name       string `xml:"name,attr"`
	Edition    string `xml:"edition,attr"`
	EditionOld string `xml:"edition-old,attr"`
	Arch       string `xml:"arch,attr"`
	Status     string `xml:"status,attr"`
	Category   string `xml:"category,attr"`
	Severity   string `xml:"severity,attr"`
	Summary    string `xml:"summary"`
}

// zypXMLStream is the root of zypper's XML output. Progress <message>
// elements surround the data; we only care about the update list.
type zypXMLStream struct {
	Updates []zypXMLUpdate `xml:"update-status>update-list>update"`
}

func zypParseXML(out string) ([]zypXMLUpdate, error) {
	var s zypXMLStream
	if err := xml.Unmarshal([]byte(out), &s); err != nil {
		return nil, fmt.Errorf("zypper xml: %w", err)
	}
	return s.Updates, nil
}

// zypParseListUpdates turns `zypper -x list-updates` into updates.
// edition-old (the installed version) only exists in newer zypper; the
// driver fills it from rpm when missing.
func zypParseListUpdates(out string) ([]model.Update, error) {
	xs, err := zypParseXML(out)
	if err != nil {
		return nil, err
	}
	var ups []model.Update
	for _, x := range xs {
		if x.Kind != "" && x.Kind != "package" {
			continue
		}
		ups = append(ups, model.Update{
			Name:           x.Name,
			Arch:           x.Arch,
			CurrentVersion: x.EditionOld,
			NewVersion:     x.Edition,
			Title:          strings.TrimSpace(x.Summary),
			RebootLikely:   linuxRebootLikely(x.Name),
		})
	}
	return ups, nil
}

// zypPatch is a SUSE patch (their name for an advisory) with the packages
// it fixes.
type zypPatch struct {
	Name     string   // SUSE-SLE-Module-Basesystem-15-SP6-2024-4100
	Severity string   // normalized
	Summary  string   // "Security update for openssl-3"
	Packages []string // "name\x00arch" keys
}

// zypParseListPatches returns the needed patches from
// `zypper -x list-patches --category security`.
func zypParseListPatches(out string) ([]zypPatch, error) {
	xs, err := zypParseXML(out)
	if err != nil {
		return nil, err
	}
	var ps []zypPatch
	for _, x := range xs {
		if x.Kind != "patch" || (x.Status != "" && x.Status != "needed") {
			continue
		}
		ps = append(ps, zypPatch{Name: x.Name, Severity: linuxSeverity(x.Severity), Summary: strings.TrimSpace(x.Summary)})
	}
	return ps, nil
}

// zypParsePatchInfo parses `zypper info -t patch NAME...` (plain text; info
// has no XML mode). It is the only place zypper tells us which packages a
// patch updates: the "Conflicts" section lists "name.arch < fixed-version"
// for each one, meaning "this patch conflicts with any older version".
//
//	Information for patch SUSE-SLE-Module-Basesystem-15-SP6-2024-4100:
//	...
//	Severity    : important
//	Conflicts   : [3]
//	    libopenssl3.x86_64 < 3.1.4-150600.5.15.1
//
// Returns patch name -> package keys ("name\x00arch").
func zypParsePatchInfo(out string) map[string][]string {
	m := map[string][]string{}
	var cur string
	inConflicts := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "Information for patch "); ok {
			cur = strings.TrimSuffix(strings.TrimSpace(rest), ":")
			inConflicts = false
			continue
		}
		if line == "" || (line[0] != ' ' && line[0] != '\t') {
			// A new "Key : value" line ends any indented list.
			inConflicts = strings.HasPrefix(line, "Conflicts")
			continue
		}
		if !inConflicts || cur == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name, arch, ok := rpmSplitNameArch(f[0])
		if !ok {
			// Some patches conflict with "srcpackage:foo"; skip those.
			continue
		}
		if strings.Contains(name, ":") {
			continue
		}
		m[cur] = append(m[cur], name+"\x00"+arch)
	}
	return m
}

// AvailableUpdates combines three zypper calls:
//
//  1. list-updates: every package with a newer version.
//  2. list-patches --category security: the needed security patches and
//     their severity.
//  3. info -t patch: which packages each security patch fixes.
//
// Commands run with Sudo because zypper only refreshes repository metadata
// as root; as a normal user it would silently use a stale cache.
func (zypperDriver) AvailableUpdates(ctx context.Context, t transport.Transport) ([]model.Update, error) {
	res, err := linuxRun(ctx, t, zypBase+"-x list-updates", true, zypOK...)
	if err != nil {
		return nil, fmt.Errorf("zypper list-updates: %w", err)
	}
	ups, err := zypParseListUpdates(string(res.Stdout))
	if err != nil {
		return nil, err
	}
	if len(ups) == 0 {
		return nil, nil
	}

	res, err = linuxRun(ctx, t, zypBase+"-x list-patches --category security", true, zypOK...)
	if err != nil {
		return nil, fmt.Errorf("zypper list-patches: %w", err)
	}
	patches, err := zypParseListPatches(string(res.Stdout))
	if err != nil {
		return nil, err
	}
	sec := map[string]zypPatch{} // package key -> worst patch covering it
	if len(patches) > 0 {
		script := zypBase + "info -t patch"
		for _, p := range patches {
			script += " " + linuxQuote(p.Name)
		}
		res, err = linuxRun(ctx, t, script, true, zypOK...)
		if err != nil {
			return nil, fmt.Errorf("zypper info: %w", err)
		}
		pkgsByPatch := zypParsePatchInfo(string(res.Stdout))
		for _, p := range patches {
			for _, k := range pkgsByPatch[p.Name] {
				if cur, ok := sec[k]; !ok || linuxSeverityRank(p.Severity) > linuxSeverityRank(cur.Severity) {
					sec[k] = p
				}
			}
		}
	}

	var cur map[string]string
	for i := range ups {
		k := ups[i].Name + "\x00" + ups[i].Arch
		if p, ok := sec[k]; ok {
			ups[i].Security = true
			ups[i].Severity = p.Severity
			ups[i].Advisory = p.Name
			if ups[i].Title == "" {
				ups[i].Title = p.Summary
			}
		}
		if ups[i].CurrentVersion == "" {
			if cur == nil {
				inv, err := rpmInventory(ctx, t)
				if err != nil {
					return nil, err
				}
				cur = rpmNewest(inv)
			}
			ups[i].CurrentVersion = cur[k]
		}
	}
	sort.SliceStable(ups, func(i, j int) bool { return ups[i].Name < ups[j].Name })
	return ups, nil
}

// Install runs `zypper update` (everything or named packages) or
// `zypper patch --category security`. If zypper first has to update itself
// it exits 103 and must be run again to install the rest, so we loop.
func (d zypperDriver) Install(ctx context.Context, t transport.Transport, p model.InstallParams) (InstallResult, error) {
	return linuxInstall(ctx, t, d, p, func(ctx context.Context, t transport.Transport, sel []model.Update) error {
		script := zypBase + "update --auto-agree-with-licenses"
		switch {
		case len(p.Packages) > 0:
			for _, u := range sel {
				script += " " + linuxQuote(u.Name+"."+u.Arch)
			}
		case p.SecurityOnly:
			script = zypBase + "patch --category security --auto-agree-with-licenses"
		}
		for range 3 {
			res, err := linuxRunTo(ctx, t, script, true, linuxProgressWriter(ctx, "zypper", len(sel)), zypOK...)
			if err != nil {
				return err
			}
			if res.ExitCode != zypExitRestartZypper {
				return nil
			}
		}
		return nil
	})
}

// zypRebootScript asks zypper (exit 102 = reboot needed). zypper versions
// without the needs-rebooting command fail with another code; then we check
// /run/reboot-needed, the flag file zypper writes after installing a patch
// marked reboot-suggested.
const zypRebootScript = `zypper needs-rebooting >/dev/null 2>&1; rc=$?
if [ $rc -eq 0 ] || [ $rc -eq 102 ]; then exit $rc; fi
if [ -f /run/reboot-needed ]; then exit 102; fi
exit 0`

func (zypperDriver) RebootRequired(ctx context.Context, t transport.Transport) (bool, []string, error) {
	res, err := linuxRun(ctx, t, zypRebootScript, false, 0, zypExitRebootNeeded)
	if err != nil {
		return false, nil, err
	}
	if res.ExitCode == zypExitRebootNeeded {
		return true, []string{"zypper needs-rebooting"}, nil
	}
	return false, nil, nil
}

func (zypperDriver) Reboot(ctx context.Context, t transport.Transport) error {
	return linuxReboot(ctx, t)
}
