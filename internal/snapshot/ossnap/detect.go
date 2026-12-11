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
// the package manager. It only reads, but runs as root because lvs,
// snapper and xfs_info need it. Every probe tolerates a missing tool.
//
// xfs_info's own output is passed through line by line ("xfs_info:" prefix)
// rather than reduced to a flag in shell: the Go side parses it, so tests
// can feed it real xfs_info output from each distribution.
//
// lvs prints pool_lv as a sixth field (empty unless the root is a thin
// LV); for a thin root the pool's data_percent follows, because a thin
// snapshot lives in that pool and a full pool is worse than no snapshot.
//
// dmi_vendor names the platform ("Amazon EC2", "Microsoft Corporation",
// "Google", "QEMU", ...): on a cloud VM with no LVM, the honest advice is
// "use the cloud's disk snapshots", and naming the cloud makes it concrete.
const linuxDetectScript = `# pw-ossnap: detect
src=$(findmnt -n -o SOURCE / 2>/dev/null)
fstype=$(findmnt -n -o FSTYPE / 2>/dev/null)
echo "root_fstype=$fstype"
echo "root_source=$src"
if findmnt -n /boot >/dev/null 2>&1; then echo "boot_separate=1"; fi
if command -v snapper >/dev/null 2>&1 && snapper -c root list >/dev/null 2>&1; then echo "snapper_root=1"; fi
if command -v lvs >/dev/null 2>&1; then
  lv=$(lvs --noheadings --nosuffix --units b --separator '|' -o vg_name,lv_name,lv_size,vg_free,lv_attr,pool_lv "$src" 2>/dev/null | tr -d ' ')
  if [ -n "$lv" ]; then
    echo "lvm=$lv"
    pool=$(echo "$lv" | cut -d'|' -f6)
    if [ -n "$pool" ]; then
      echo "lvm_pool_data=$(lvs --noheadings -o data_percent "$(echo "$lv" | cut -d'|' -f1)/$pool" 2>/dev/null | tr -d ' ')"
    fi
  fi
fi
if [ "$fstype" = xfs ] && command -v xfs_info >/dev/null 2>&1; then
  xfs_info / 2>/dev/null | sed 's/^/xfs_info:/'
fi
if command -v zfs >/dev/null 2>&1; then echo "zfs_tool=1"; fi
if command -v stratis >/dev/null 2>&1; then echo "stratis_tool=1"; fi
if [ -r /sys/class/dmi/id/sys_vendor ]; then echo "dmi_vendor=$(cat /sys/class/dmi/id/sys_vendor)"; fi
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
	// XFSInfo is true when xfs_info output was seen (root is XFS and
	// xfsprogs is installed); XFSReflink is its reflink flag. Reflink
	// (shared, copy-on-write data blocks) is the default in mkfs.xfs
	// since xfsprogs 5.1 upstream and since RHEL 8 (xfsprogs 4.19 with a
	// Red Hat patch); file systems made earlier, such as Amazon Linux 2
	// images, have reflink=0, and it cannot be turned on afterwards.
	XFSInfo, XFSReflink bool
	// PoolDataPercent is the thin pool's data usage for a thin root LV,
	// or -1 when unknown / not thin.
	PoolDataPercent float64
	StratisTool     bool
	DMIVendor       string // /sys/class/dmi/id/sys_vendor
}

type lvInfo struct {
	VG, LV       string
	Size, VGFree int64 // bytes
	Attr         string
	Pool         string // thin pool of a thin LV, else ""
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
	f := linuxFacts{PoolDataPercent: -1}
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "xfs_info:"); ok {
			f.XFSInfo = true
			// e.g. "         =    reflink=1    bigtime=1 inobtcount=1"
			for _, w := range strings.FieldsFunc(rest, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
				if w == "reflink=1" {
					f.XFSReflink = true
				}
			}
			continue
		}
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
		case "stratis_tool":
			f.StratisTool = v == "1"
		case "dmi_vendor":
			f.DMIVendor = v
		case "lvm_pool_data":
			if pct, err := strconv.ParseFloat(v, 64); err == nil {
				f.PoolDataPercent = pct
			}
		case "lvm":
			// 6 fields since pool_lv was added; 5 from older scripts.
			p := strings.Split(v, "|")
			if len(p) != 5 && len(p) != 6 {
				continue
			}
			size, err1 := strconv.ParseInt(p[2], 10, 64)
			free, err2 := strconv.ParseInt(p[3], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			f.LVM = &lvInfo{VG: p[0], LV: p[1], Size: size, VGFree: free, Attr: p[4]}
			if len(p) == 6 {
				f.LVM.Pool = p[5]
			}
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

// thinPoolMaxPercent: a thin root whose pool is fuller than this is not
// snapshotted. A thin snapshot costs nothing up front, but every block the
// install rewrites is a new allocation in the pool, and a thin pool that
// runs out of data space errors out (or queues) writes on EVERY thin LV
// in it, the root included: far worse than having no snapshot.
const thinPoolMaxPercent = 90

// stratisRoot reports a root file system on Stratis (RHEL's
// pool-based storage, XFS on dm-thin). Its device is a symlink under
// /dev/stratis/<pool>/<fs>, or appears as /dev/mapper/stratis-1-<uuid>-thin-fs-<uuid>.
func stratisRoot(src string) bool {
	return strings.HasPrefix(src, "/dev/stratis/") || strings.HasPrefix(src, "/dev/mapper/stratis-")
}

// cloudAdvice names the platform's own disk snapshots when the DMI vendor
// identifies a public cloud, else gives the generic advice.
func cloudAdvice(vendor string) string {
	switch {
	case strings.Contains(vendor, "Amazon"):
		return "this is an AWS EC2 instance: add an aws snapshot target for this server (EBS snapshot) for full rollback"
	case strings.Contains(vendor, "Microsoft"):
		return "this looks like an Azure (or Hyper-V) VM: add an azure or hyperv snapshot target for this server for full rollback"
	case strings.Contains(vendor, "Google"):
		return "this is a Google Cloud VM: Patchwright has no GCP snapshot provider yet; take a persistent-disk snapshot before patching for full rollback"
	}
	return "for full rollback, add a hypervisor or cloud snapshot target for this server, or move the root file system onto (thin) LVM with free space"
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
	// XFS needs no special handling for LVM: lvcreate suspends the origin
	// through device-mapper, which freezes the file system (any type) for
	// the instant the snapshot is made, so the snapshot is consistent.
	// See lvmCreate for why Patchwright does not call fsfreeze itself.
	xfsNote := ""
	if f.RootFSType == "xfs" {
		xfsNote = " (XFS is frozen by device-mapper while the snapshot is created)"
	}
	if f.LVM != nil {
		switch {
		case f.LVM.thin() && f.PoolDataPercent >= thinPoolMaxPercent:
			c.note("thin LVM root %s/%s: thin pool %s is %.0f%% full; snapshots are refused above %d%% because a full pool stops writes on every LV in it. Extend the pool (lvextend) first",
				f.LVM.VG, f.LVM.LV, f.LVM.Pool, f.PoolDataPercent, thinPoolMaxPercent)
		case f.LVM.thin():
			pool := ""
			if f.PoolDataPercent >= 0 {
				pool = fmt.Sprintf(" in pool %s (%.0f%% used)", f.LVM.Pool, f.PoolDataPercent)
			}
			c.add(MethodInfo{Method: MethodLVM, FullRollback: true, RequiresReboot: true,
				Detail: fmt.Sprintf("thin LVM root %s/%s: thin snapshot%s%s; revert = lvconvert --merge + reboot%s", f.LVM.VG, f.LVM.LV, pool, xfsNote, bootNote)})
		default:
			if size, why := p.Settings.lvmSnapshotSize(*f.LVM); why != "" {
				c.note("%s", why)
			} else {
				c.add(MethodInfo{Method: MethodLVM, FullRollback: true, RequiresReboot: true,
					Detail: fmt.Sprintf("LVM root %s/%s: %d MiB copy-on-write snapshot%s; revert = lvconvert --merge + reboot. If more than %d MiB change before revert, the snapshot becomes invalid%s",
						f.LVM.VG, f.LVM.LV, size, xfsNote, size, bootNote)})
			}
		}
	}
	if f.RootFSType == "zfs" && f.ZFSTool {
		c.add(MethodInfo{Method: MethodZFS, FullRollback: true, RequiresReboot: true,
			Detail: "ZFS root dataset " + f.RootSource + ": zfs snapshot; revert = zfs rollback of the running root + immediate reboot (boot environments such as zectl are safer if available)" + bootNote})
	}
	// XFS straight on a partition (Amazon Linux, most cloud images): XFS
	// itself has no snapshots, and without LVM underneath there is no
	// block layer to snapshot from inside the OS. Say so plainly.
	xfsPlain := f.RootFSType == "xfs" && f.LVM == nil
	switch {
	case xfsPlain && stratisRoot(f.RootSource):
		c.note("root is a Stratis file system (%s): Stratis can snapshot it ('stratis filesystem snapshot'), but Patchwright does not revert a running Stratis root yet; %s", f.RootSource, cloudAdvice(f.DMIVendor))
	case xfsPlain:
		c.note("root is XFS directly on %s (no LVM): XFS has no snapshots of its own and there is no volume manager to snapshot from inside the OS; %s", f.RootSource, cloudAdvice(f.DMIVendor))
	}
	if p.Settings.DisablePackageRollback {
		if len(c.Methods) == 0 {
			c.note("package-level rollback is disabled (disable_package_rollback)")
		}
		return c
	}
	// On a package-only host with reflink XFS, keep a copy-on-write copy
	// of /etc as well: it is nearly free (no data is copied until a file
	// changes) and lets an admin recover configuration files that package
	// scripts rewrote, which a package rollback does not undo.
	etcCopy := ""
	if len(c.Methods) == 0 && p.reflinkEtc(f) {
		etcCopy = ". The root is reflink-enabled XFS, so a copy-on-write copy of /etc is also kept under " + stateDir + " for MANUAL recovery of configuration files (revert does not restore it)"
	}
	switch f.PkgTool {
	case "dnf", "yum":
		c.add(MethodInfo{Method: MethodDNFHistory, Detail: f.PkgTool + " history rollback to the last transaction before the install: undoes package changes only (not config edits or data); needs the old package versions to still be in the repositories" + etcCopy})
	case "apt-get", "zypper":
		c.add(MethodInfo{Method: MethodPackageVersions, Detail: "records every package version before the install and reinstalls the changed ones on revert (best effort: the old versions must still be downloadable, packages that were newly installed are left in place)" + etcCopy})
	default:
		c.note("no supported package manager found")
	}
	if len(c.Methods) > 0 && !c.Methods[0].FullRollback {
		c.note("only package-level rollback is available: the root file system is %q on %q (not btrfs+snapper, LVM or ZFS)", f.RootFSType, f.RootSource)
	}
	return c
}

// reflinkEtc reports whether package-level snapshots on this host also
// keep a reflink copy of /etc.
func (p *Provider) reflinkEtc(f linuxFacts) bool {
	return f.RootFSType == "xfs" && f.XFSReflink && !p.Settings.DisableReflinkBackup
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
