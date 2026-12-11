package ossnap

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
)

// stateDir holds what Patchwright keeps on a Linux host for OS-level
// snapshots: package manifests and /boot archives. It lives on the root
// file system on purpose: a file written there before the snapshot is part
// of the snapshot, and still readable right up to the revert reboot.
const stateDir = "/var/lib/patchwright/ossnap"

func (p *Provider) linuxCreate(ctx context.Context, t transport.Transport, caps Capabilities, ref *snapshot.SnapshotRef) error {
	f := caps.linux
	name := ref.Name
	switch caps.Best.Method {
	case MethodSnapper:
		// "single" rather than a pre/post pair: a "post" would need a hook
		// after the install, and rollback works the same from either.
		// zypper's own snapper plugin still adds its pre/post pair around
		// the install. No cleanup algorithm: retention is Patchwright's.
		out, err := runSh(ctx, t, "snapper -c root create --type single --print-number --userdata patchwright=1 --description "+shq(name))
		if err != nil {
			return fmt.Errorf("snapper create: %w", err)
		}
		n := strings.TrimSpace(out)
		if _, err := strconv.Atoi(n); err != nil {
			return fmt.Errorf("snapper create: unexpected output %q", out)
		}
		ref.ID = n
		return nil

	case MethodLVM, MethodZFS:
		// /boot on its own partition is outside the root snapshot, yet it
		// holds the kernels and bootloader config that must match the
		// modules under /lib/modules. Archive it first (inside the root
		// file system, so the archive is in the snapshot too).
		if f.BootSeparate {
			tar := stateDir + "/" + name + "-boot.tar"
			if _, err := runSh(ctx, t, "mkdir -p "+stateDir+" && chmod 700 "+stateDir+" && tar -C /boot --one-file-system -cpf "+shq(tar)+" ."); err != nil {
				return fmt.Errorf("archive /boot: %w", err)
			}
			ref.Extra["boot_tar"] = tar
		}
		var err error
		if caps.Best.Method == MethodLVM {
			err = p.lvmCreate(ctx, t, *f.LVM, ref)
		} else {
			ref.ID = f.RootSource + "@" + name
			if _, err = runSh(ctx, t, "zfs snapshot "+shq(ref.ID)); err != nil {
				err = fmt.Errorf("zfs snapshot: %w", err)
			}
		}
		if err != nil && ref.Extra["boot_tar"] != "" {
			_, _ = runSh(context.WithoutCancel(ctx), t, "rm -f "+shq(ref.Extra["boot_tar"]))
			delete(ref.Extra, "boot_tar")
		}
		return err

	case MethodDNFHistory:
		out, err := runSh(ctx, t, f.PkgTool+" history list")
		if err != nil {
			return fmt.Errorf("%s history: %w", f.PkgTool, err)
		}
		id := parseHistoryLastID(out)
		if id == 0 {
			return fmt.Errorf("%s history has no transactions to roll back to", f.PkgTool)
		}
		ref.ID = strconv.Itoa(id)
		ref.Extra["pkg_tool"] = f.PkgTool
		return nil

	case MethodPackageVersions:
		path := stateDir + "/" + name + ".pkgs"
		script := "mkdir -p " + stateDir + " && chmod 700 " + stateDir + " && " + manifestCmd(f.PkgTool) + " > " + shq(path+".tmp") + " && mv " + shq(path+".tmp") + " " + shq(path)
		if _, err := runSh(ctx, t, script); err != nil {
			return fmt.Errorf("record package versions: %w", err)
		}
		ref.ID = path
		ref.Extra["pkg_tool"] = f.PkgTool
		return nil
	}
	return fmt.Errorf("os snapshot: method %q is not a Linux method", caps.Best.Method)
}

func (p *Provider) lvmCreate(ctx context.Context, t transport.Transport, lv lvInfo, ref *snapshot.SnapshotRef) error {
	origin := lv.VG + "/" + lv.LV
	cmd := "lvcreate -s -n " + shq(ref.Name)
	if !lv.thin() {
		size, why := p.Settings.lvmSnapshotSize(lv)
		if why != "" {
			return fmt.Errorf("%w: %s", snapshot.ErrUnsupported, why)
		}
		cmd += " -L " + strconv.FormatInt(size, 10) + "m"
		ref.Extra["size_mb"] = strconv.FormatInt(size, 10)
	}
	if _, err := runSh(ctx, t, cmd+" "+shq(origin)); err != nil {
		return fmt.Errorf("lvcreate: %w", err)
	}
	ref.ID = lv.VG + "/" + ref.Name
	ref.Extra["origin"] = origin
	return nil
}

// manifestCmd prints "key<TAB>version" for every installed package. The
// key is what the package manager accepts back in "key=version":
// name:arch for apt, name.arch for zypper.
func manifestCmd(tool string) string {
	if tool == "zypper" {
		return `rpm -qa --qf '%{NAME}.%{ARCH}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n'`
	}
	return `dpkg-query -W -f='${db:Status-Abbrev}\t${Package}:${Architecture}\t${Version}\n' | awk -F'\t' '$1 ~ /^ii/ {print $2"\t"$3}'`
}

// boot restore: extract to a temp dir first (so a bad archive changes
// nothing), then replace /boot's contents except mount points such as
// /boot/efi, whose bootloader is shared with every kernel.
func bootRestoreScript(tar string) string {
	return `set -e
tmp=$(mktemp -d /var/tmp/pw-boot.XXXXXX)
tar -C "$tmp" -xpf ` + shq(tar) + `
for e in /boot/* /boot/.[!.]*; do
  [ -e "$e" ] || continue
  if mountpoint -q "$e"; then continue; fi
  rm -rf "$e"
done
cp -a "$tmp"/. /boot/
rm -rf "$tmp"
sync`
}

func (p *Provider) linuxRevert(ctx context.Context, t transport.Transport, ref snapshot.SnapshotRef) (revertPlan, error) {
	restoreBoot := func() error {
		if tar := ref.Extra["boot_tar"]; tar != "" {
			if _, err := runSh(ctx, t, bootRestoreScript(tar)); err != nil {
				return fmt.Errorf("restore /boot from %s (the root revert is already scheduled; fix /boot before rebooting): %w", tar, err)
			}
		}
		return nil
	}
	switch method(ref) {
	case MethodSnapper:
		// rollback makes a read-write copy of snapshot N the default
		// subvolume; it is what the next boot mounts as /.
		if _, err := runSh(ctx, t, "snapper -c root rollback "+shq(ref.ID)); err != nil {
			return revertPlan{}, fmt.Errorf("snapper rollback: %w", err)
		}
		return revertPlan{reboot: true}, nil

	case MethodLVM:
		// A classic snapshot that overflowed is marked invalid ('I' in
		// the 5th lv_attr character) and can no longer be merged.
		out, err := runSh(ctx, t, "lvs --noheadings -o lv_attr "+shq(ref.ID))
		if err != nil {
			return revertPlan{}, fmt.Errorf("snapshot volume %s not found: %w", ref.ID, err)
		}
		if a := strings.TrimSpace(out); len(a) >= 5 && a[4] == 'I' {
			return revertPlan{}, fmt.Errorf("LVM snapshot %s is invalid (it overflowed: more data changed than it could hold); it cannot be reverted", ref.ID)
		}
		// The root LV is in use, so LVM defers the merge to the next
		// activation, i.e. the reboot below.
		if _, err := runSh(ctx, t, "lvconvert --merge "+shq(ref.ID)); err != nil {
			return revertPlan{}, fmt.Errorf("lvconvert --merge: %w", err)
		}
		if err := restoreBoot(); err != nil {
			return revertPlan{}, err
		}
		return revertPlan{reboot: true}, nil

	case MethodZFS:
		// Rolls back the mounted root in place; the reboot follows
		// immediately so nothing keeps running on files that changed
		// underneath it. Fails (rather than destroying them) if newer
		// snapshots of the dataset exist.
		if _, err := runSh(ctx, t, "zfs rollback "+shq(ref.ID)); err != nil {
			return revertPlan{}, fmt.Errorf("zfs rollback: %w", err)
		}
		if err := restoreBoot(); err != nil {
			return revertPlan{}, err
		}
		return revertPlan{reboot: true}, nil

	case MethodDNFHistory:
		tool := ref.Extra["pkg_tool"]
		out, err := runSh(ctx, t, tool+" history list")
		if err != nil {
			return revertPlan{}, fmt.Errorf("%s history: %w", tool, err)
		}
		if strconv.Itoa(parseHistoryLastID(out)) == ref.ID {
			return revertPlan{}, nil // nothing was installed since
		}
		// "rollback N" undoes every transaction after N (an install job
		// may have made several), unlike "undo", which undoes one.
		if _, err := runSh(ctx, t, tool+" -y history rollback "+shq(ref.ID)); err != nil {
			return revertPlan{}, fmt.Errorf("%s history rollback %s: %w", tool, ref.ID, err)
		}
		return revertPlan{}, nil

	case MethodPackageVersions:
		return revertPlan{}, p.revertVersions(ctx, t, ref)
	}
	return revertPlan{}, fmt.Errorf("os snapshot: unknown Linux method %q", method(ref))
}

func (p *Provider) revertVersions(ctx context.Context, t transport.Transport, ref snapshot.SnapshotRef) error {
	tool := ref.Extra["pkg_tool"]
	saved, err := runSh(ctx, t, "cat "+shq(ref.ID))
	if err != nil {
		return fmt.Errorf("read package manifest %s: %w", ref.ID, err)
	}
	cur, err := runSh(ctx, t, manifestCmd(tool))
	if err != nil {
		return fmt.Errorf("list installed packages: %w", err)
	}
	targets := versionTargets(parseManifest(saved), parseManifest(cur), tool)
	if len(targets) == 0 {
		return nil
	}
	quoted := make([]string, len(targets))
	for i, s := range targets {
		quoted[i] = shq(s)
	}
	var cmd string
	if tool == "zypper" {
		cmd = "zypper --non-interactive install --oldpackage " + strings.Join(quoted, " ")
	} else {
		cmd = "DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold " + strings.Join(quoted, " ")
	}
	if _, err := runSh(ctx, t, cmd); err != nil {
		return fmt.Errorf("reinstall previous package versions (they may no longer be in the repositories): %w", err)
	}
	return nil
}

func (p *Provider) linuxDelete(ctx context.Context, t transport.Transport, ref snapshot.SnapshotRef) error {
	rmBoot := ""
	if tar := ref.Extra["boot_tar"]; tar != "" {
		rmBoot = "; rm -f " + shq(tar)
	}
	switch method(ref) {
	case MethodSnapper:
		out, err := runSh(ctx, t, "snapper -c root delete "+shq(ref.ID))
		if err != nil && !strings.Contains(strings.ToLower(err.Error()+out), "not found") {
			return fmt.Errorf("snapper delete: %w", err)
		}
		return nil
	case MethodLVM:
		// After a revert the snapshot was merged into the origin and no
		// longer exists, so a missing LV is success.
		_, err := runSh(ctx, t, "set -e; if lvs "+shq(ref.ID)+" >/dev/null 2>&1; then lvremove -y "+shq(ref.ID)+"; fi"+rmBoot)
		return err
	case MethodZFS:
		_, err := runSh(ctx, t, "set -e; if zfs list -H -t snapshot "+shq(ref.ID)+" >/dev/null 2>&1; then zfs destroy "+shq(ref.ID)+"; fi"+rmBoot)
		return err
	case MethodPackageVersions:
		_, err := runSh(ctx, t, "rm -f "+shq(ref.ID))
		return err
	case MethodDNFHistory:
		return nil
	}
	return errors.New("os snapshot: unknown Linux method " + string(method(ref)))
}

// parseHistoryLastID returns the highest transaction id in "dnf history
// list" / "yum history list" output. It accepts both the classic table
// ("    5 | install -y x | ...") and dnf5's space-separated one.
func parseHistoryLastID(out string) int {
	best := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.FieldsFunc(line, func(r rune) bool { return r == '|' || r == ' ' || r == '\t' })
		if len(f) < 2 {
			continue
		}
		if n, err := strconv.Atoi(f[0]); err == nil && n > best {
			best = n
		}
	}
	return best
}

// parseManifest reads "key<TAB>version" lines.
func parseManifest(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok || k == "" || v == "" || strings.Contains(k, "(none)") {
			continue // rpm's gpg-pubkey pseudo-packages have no arch
		}
		m[k] = v
	}
	return m
}

// versionTargets lists "key=version" for every package that changed or
// disappeared since the manifest. Packages that are new since then are
// left alone: removing them could take dependencies the old set also
// needs, and an extra package rarely breaks a host.
func versionTargets(saved, cur map[string]string, tool string) []string {
	var out []string
	for k, v := range saved {
		if cur[k] == v {
			continue
		}
		key := k
		if tool != "zypper" {
			key = strings.TrimSuffix(key, ":all") // apt rejects an explicit :all
		}
		out = append(out, key+"="+v)
	}
	sort.Strings(out)
	return out
}
