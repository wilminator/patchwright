package ossnap

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/transport"
)

// MethodInfo describes one usable protection method on a host.
type MethodInfo struct {
	Method Method `json:"method"`
	// FullRollback: revert restores the whole system disk/volume (config
	// files, services, everything), not just package versions.
	FullRollback bool `json:"full_rollback"`
	// RequiresReboot: revert restarts the server.
	RequiresReboot bool   `json:"requires_reboot"`
	Detail         string `json:"detail"`
}

// Capabilities is what a host offers, as returned by the capabilities API.
type Capabilities struct {
	ServerID int64        `json:"server_id"`
	OSFamily string       `json:"os_family"`
	Methods  []MethodInfo `json:"methods"` // usable methods, best first
	Best     *MethodInfo  `json:"best"`    // nil: this host cannot be protected
	// Notes explain why better methods are unavailable, and caveats.
	Notes []string `json:"notes"`

	linux *linuxFacts
	win   *winFacts
}

func (c *Capabilities) add(m MethodInfo) {
	c.Methods = append(c.Methods, m)
	if c.Best == nil {
		c.Best = &c.Methods[0]
	}
}

func (c *Capabilities) note(format string, args ...any) {
	c.Notes = append(c.Notes, fmt.Sprintf(format, args...))
}

func (p *Provider) detect(ctx context.Context, t transport.Transport, srv model.Server) (Capabilities, error) {
	switch srv.OSFamily {
	case "linux":
		f, err := detectLinux(ctx, t)
		if err != nil {
			return Capabilities{}, err
		}
		return p.linuxCapabilities(f), nil
	case "windows":
		f, err := detectWindows(ctx, t)
		if err != nil {
			return Capabilities{}, err
		}
		return p.winCapabilities(f), nil
	case "":
		return Capabilities{}, fmt.Errorf("server %d has not been scanned yet (OS family unknown); run a scan first", srv.ID)
	default:
		return Capabilities{}, fmt.Errorf("os snapshots: unsupported OS family %q", srv.OSFamily)
	}
}

// ---- Linux ----

// linuxDetectScript prints key=value facts about the root file system and
// the package manager. It only reads, but runs as root because lvs and
// snapper need it. Every probe tolerates a missing tool.
const linuxDetectScript = `# pw-ossnap: detect
src=$(findmnt -n -o SOURCE / 2>/dev/null)
echo "root_fstype=$(findmnt -n -o FSTYPE / 2>/dev/null)"
echo "root_source=$src"
if findmnt -n /boot >/dev/null 2>&1; then echo "boot_separate=1"; fi
if command -v snapper >/dev/null 2>&1 && snapper -c root list >/dev/null 2>&1; then echo "snapper_root=1"; fi
if command -v lvs >/dev/null 2>&1; then
  lv=$(lvs --noheadings --nosuffix --units b --separator '|' -o vg_name,lv_name,lv_size,vg_free,lv_attr "$src" 2>/dev/null | tr -d ' ')
  if [ -n "$lv" ]; then echo "lvm=$lv"; fi
fi
if command -v zfs >/dev/null 2>&1; then echo "zfs_tool=1"; fi
for t in dnf yum zypper apt-get; do
  if command -v "$t" >/dev/null 2>&1; then echo "pkg=$t"; break; fi
done
`

// linuxFacts is the parsed output of linuxDetectScript.
type linuxFacts struct {
	RootFSType   string
	RootSource   string
	BootSeparate bool
	SnapperRoot  bool
	LVM          *lvInfo
	ZFSTool      bool
	PkgTool      string // dnf | yum | zypper | apt-get | ""
}

type lvInfo struct {
	VG, LV       string
	Size, VGFree int64 // bytes
	Attr         string
}

// thin reports a thin-provisioned LV ('V' in lv_attr): its snapshots need
// no size and live in the thin pool.
func (l lvInfo) thin() bool { return strings.HasPrefix(l.Attr, "V") }

func detectLinux(ctx context.Context, t transport.Transport) (linuxFacts, error) {
	out, err := runSh(ctx, t, linuxDetectScript)
	if err != nil {
		return linuxFacts{}, fmt.Errorf("detect snapshot capabilities: %w", err)
	}
	return parseLinuxFacts(out), nil
}

func parseLinuxFacts(out string) linuxFacts {
	var f linuxFacts
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "root_fstype":
			f.RootFSType = v
		case "root_source":
			f.RootSource = v
		case "boot_separate":
			f.BootSeparate = v == "1"
		case "snapper_root":
			f.SnapperRoot = v == "1"
		case "zfs_tool":
			f.ZFSTool = v == "1"
		case "pkg":
			f.PkgTool = v
		case "lvm":
			p := strings.Split(v, "|")
			if len(p) != 5 {
				continue
			}
			size, err1 := strconv.ParseInt(p[2], 10, 64)
			free, err2 := strconv.ParseInt(p[3], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			f.LVM = &lvInfo{VG: p[0], LV: p[1], Size: size, VGFree: free, Attr: p[4]}
		}
	}
	return f
}

// lvmSnapshotSize returns the snapshot size in MiB, or 0 with a reason
// when the volume group has too little free space.
func (s Settings) lvmSnapshotSize(lv lvInfo) (int64, string) {
	const mib = 1 << 20
	want := lv.Size * int64(s.LVMSnapshotPercent) / 100 / mib
	size := min(want, lv.VGFree/mib)
	if size < int64(s.LVMMinSizeMB) {
		return 0, fmt.Sprintf("LVM root %s/%s: volume group %s has %d MiB free; at least %d MiB are needed for a snapshot (lvm_min_size_mb)",
			lv.VG, lv.LV, lv.VG, lv.VGFree/mib, s.LVMMinSizeMB)
	}
	return size, ""
}

// linuxCapabilities ranks the methods: disk-level methods first (they undo
// everything), package-level ones last.
func (p *Provider) linuxCapabilities(f linuxFacts) Capabilities {
	c := Capabilities{OSFamily: "linux", linux: &f}
	bootNote := ""
	if f.BootSeparate {
		bootNote = "; /boot is a separate file system, so Patchwright archives it before the snapshot and restores it on revert"
	}
	switch {
	case f.RootFSType == "btrfs" && f.SnapperRoot:
		c.add(MethodInfo{Method: MethodSnapper, FullRollback: true, RequiresReboot: true,
			Detail: "btrfs root with snapper: snapshot of the root subvolume; revert = snapper rollback + reboot (subvolumes excluded from snapshots, such as /home, /var or /srv on SUSE, are not rolled back)"})
	case f.RootFSType == "btrfs":
		c.note("btrfs root without a snapper \"root\" config: install snapper and run 'snapper -c root create-config /' to get full rollback")
	}
	if f.LVM != nil {
		if f.LVM.thin() {
			c.add(MethodInfo{Method: MethodLVM, FullRollback: true, RequiresReboot: true,
				Detail: fmt.Sprintf("thin LVM root %s/%s: thin snapshot; revert = lvconvert --merge + reboot%s", f.LVM.VG, f.LVM.LV, bootNote)})
		} else if size, why := p.Settings.lvmSnapshotSize(*f.LVM); why != "" {
			c.note("%s", why)
		} else {
			c.add(MethodInfo{Method: MethodLVM, FullRollback: true, RequiresReboot: true,
				Detail: fmt.Sprintf("LVM root %s/%s: %d MiB copy-on-write snapshot; revert = lvconvert --merge + reboot. If more than %d MiB change before revert, the snapshot becomes invalid%s",
					f.LVM.VG, f.LVM.LV, size, size, bootNote)})
		}
	}
	if f.RootFSType == "zfs" && f.ZFSTool {
		c.add(MethodInfo{Method: MethodZFS, FullRollback: true, RequiresReboot: true,
			Detail: "ZFS root dataset " + f.RootSource + ": zfs snapshot; revert = zfs rollback of the running root + immediate reboot (boot environments such as zectl are safer if available)" + bootNote})
	}
	if p.Settings.DisablePackageRollback {
		if len(c.Methods) == 0 {
			c.note("package-level rollback is disabled (disable_package_rollback)")
		}
		return c
	}
	switch f.PkgTool {
	case "dnf", "yum":
		c.add(MethodInfo{Method: MethodDNFHistory, Detail: f.PkgTool + " history rollback to the last transaction before the install: undoes package changes only (not config edits or data); needs the old package versions to still be in the repositories"})
	case "apt-get", "zypper":
		c.add(MethodInfo{Method: MethodPackageVersions, Detail: "records every package version before the install and reinstalls the changed ones on revert (best effort: the old versions must still be downloadable, packages that were newly installed are left in place)"})
	default:
		c.note("no supported package manager found")
	}
	if len(c.Methods) > 0 && !c.Methods[0].FullRollback {
		c.note("only package-level rollback is available: the root file system is %q on %q (not btrfs+snapper, LVM or ZFS)", f.RootFSType, f.RootSource)
	}
	return c
}

// ---- Windows ----

// winFacts is the JSON printed by the "detect" script.
type winFacts struct {
	ProductType    int    `json:"productType"` // 1 workstation, 2 domain controller, 3 server
	Caption        string `json:"caption"`
	SystemDrive    string `json:"systemDrive"`
	RestoreEnabled bool   `json:"restoreEnabled"`
	PolicyDisabled bool   `json:"policyDisabled"`
	VSS            bool   `json:"vss"`
}

func detectWindows(ctx context.Context, t transport.Transport) (winFacts, error) {
	var f winFacts
	out, err := runPS(ctx, t, "detect", nil)
	if err != nil {
		return f, fmt.Errorf("detect snapshot capabilities: %w", err)
	}
	if err := json.Unmarshal(out, &f); err != nil {
		return f, fmt.Errorf("detect snapshot capabilities: %w", err)
	}
	return f, nil
}

func (p *Provider) winCapabilities(f winFacts) Capabilities {
	c := Capabilities{OSFamily: "windows", win: &f}
	if f.ProductType == 1 {
		switch {
		case f.PolicyDisabled:
			c.note("System Restore is disabled by Group Policy (DisableSR)")
		case f.RestoreEnabled || p.Settings.EnableSystemProtection:
			d := "System Restore point; revert = Restore-Computer, which restarts the computer. Restores system files, registry and programs; documents are not touched"
			if !f.RestoreEnabled {
				d += ". System Protection is off and will be turned on for " + f.SystemDrive + " (enable_system_protection)"
			}
			c.add(MethodInfo{Method: MethodRestorePoint, FullRollback: true, RequiresReboot: true, Detail: d})
		default:
			c.note("System Protection is off for %s; set enable_system_protection on the os provider (or turn it on) to use restore points", f.SystemDrive)
		}
	} else {
		c.note("Windows Server has no System Restore: only uninstalling the installed updates is possible")
	}
	if p.Settings.DisablePackageRollback {
		if len(c.Methods) == 0 {
			c.note("package-level rollback is disabled (disable_package_rollback)")
		}
		return c
	}
	d := "records the installed KBs; revert uninstalls the KBs added since with wusa (best effort: servicing stack updates and some cumulative updates cannot be uninstalled; may restart)"
	if p.Settings.WindowsVSS && f.VSS {
		d += ". A VSS shadow copy of " + f.SystemDrive + " is also kept for manual file recovery (not used by revert)"
	}
	c.add(MethodInfo{Method: MethodKBUninstall, RequiresReboot: true, Detail: d})
	return c
}
