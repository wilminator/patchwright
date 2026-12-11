package kvm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/snapshot"
	"github.com/wilminator/patchwright/internal/transport"
)

// Methods, recorded in SnapshotRef.Extra["method"].
const (
	methodInternal = "internal" // libvirt internal snapshot inside qcow2
	methodStorage  = "storage"  // ZFS zvol and/or LVM snapshots on the host
)

// volume is one block-device disk resolved to its storage object.
type volume struct {
	Target string // guest device, e.g. vdb
	ZFS    string // dataset of a zvol, e.g. tank/vm/web1-disk0
	LVM    string // vg/lv
	Thin   bool   // thin LV: snapshots need no size
}

// plan decides how to snapshot a domain: internal when every disk is a
// qcow2 file; storage when every disk is a zvol or an LVM volume. Anything
// else (raw image files, network disks, a mix of qcow2 and block devices)
// is ErrUnsupported with the reason, because skipping a disk would make
// the snapshot silently incomplete.
func (p *Provider) plan(ctx context.Context, t transport.Transport, d parsedDomain) (string, []volume, error) {
	if len(d.Disks) == 0 {
		return "", nil, fmt.Errorf("kvm: %w: domain %s has no writable disks", snapshot.ErrUnsupported, d.Name)
	}
	qcow, block := 0, 0
	for _, x := range d.Disks {
		switch {
		case x.Type == "file" && x.Format == "qcow2":
			qcow++
		case x.Type == "block":
			block++
		default:
			return "", nil, fmt.Errorf("kvm: %w: disk %s (%s, %s %s) is neither a qcow2 file nor a zvol/LVM block device",
				snapshot.ErrUnsupported, x.Target, x.Source, x.Type, x.Format)
		}
	}
	if qcow > 0 && block > 0 {
		return "", nil, fmt.Errorf("kvm: %w: domain %s mixes qcow2 files and block devices; one snapshot cannot cover both", snapshot.ErrUnsupported, d.Name)
	}
	if qcow > 0 {
		return methodInternal, nil, nil
	}
	var vols []volume
	for _, x := range d.Disks {
		if ds, ok := strings.CutPrefix(x.Source, "/dev/zvol/"); ok {
			vols = append(vols, volume{Target: x.Target, ZFS: ds})
			continue
		}
		v, err := p.resolveLV(ctx, t, x)
		if err != nil {
			return "", nil, err
		}
		vols = append(vols, v)
	}
	return methodStorage, vols, nil
}

// resolveLV asks LVM which volume a block device is. --nameprefixes gives
// KEY='value' pairs, which are unambiguous to parse.
func (p *Provider) resolveLV(ctx context.Context, t transport.Transport, x Disk) (volume, error) {
	out, err := p.run(ctx, t, "lvs", "lvs --noheadings --nameprefixes -o vg_name,lv_name,lv_attr -- "+shellQuote(x.Source))
	if err != nil {
		return volume{}, fmt.Errorf("kvm: %w: disk %s (%s) is a block device but not a zvol or LVM volume: %v", snapshot.ErrUnsupported, x.Target, x.Source, err)
	}
	kv := map[string]string{}
	for _, f := range strings.Fields(out) {
		if k, v, ok := strings.Cut(f, "="); ok {
			kv[k] = strings.Trim(v, "'")
		}
	}
	vg, lv := kv["LVM2_VG_NAME"], kv["LVM2_LV_NAME"]
	if vg == "" || lv == "" {
		return volume{}, fmt.Errorf("kvm: %w: disk %s (%s): lvs did not name a volume", snapshot.ErrUnsupported, x.Target, x.Source)
	}
	// lv_attr's first letter is the volume type; "V" is a thin volume.
	return volume{Target: x.Target, LVM: vg + "/" + lv, Thin: strings.HasPrefix(kv["LVM2_LV_ATTR"], "V")}, nil
}

// inspect reads a domain's live XML and state.
func (p *Provider) inspect(ctx context.Context, t transport.Transport, uuid string) (parsedDomain, string, error) {
	out, err := p.run(ctx, t, "inspect", fmt.Sprintf(`U=%s
virsh -q -c "$URI" domstate "$U"
echo "===PW-SEC xml"
virsh -q -c "$URI" dumpxml "$U"`, shellQuote(uuid)))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "domain not found") || strings.Contains(err.Error(), "failed to get domain") {
			return parsedDomain{}, "", fmt.Errorf("kvm: %w: %s", snapshot.ErrVMNotFound, uuid)
		}
		return parsedDomain{}, "", err
	}
	state, xmlText, _ := strings.Cut(out, "===PW-SEC xml")
	d, err := parseDomainXML(strings.TrimSpace(xmlText))
	if err != nil {
		return parsedDomain{}, "", fmt.Errorf("kvm: %w", err)
	}
	return d, strings.TrimSpace(state), nil
}

// Snapshot takes the snapshot with the method plan picks. opts.Quiesce is
// honoured for storage snapshots as "freeze, fail without an agent" even
// if the consistency setting is weaker.
func (p *Provider) Snapshot(ctx context.Context, vm snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: Kind, VM: vm, Name: name, ID: name, Extra: map[string]string{}}
	err := p.with(ctx, func(t transport.Transport) error {
		d, state, err := p.inspect(ctx, t, vm.ID)
		if err != nil {
			return err
		}
		method, vols, err := p.plan(ctx, t, d)
		if err != nil {
			return err
		}
		out.Extra["method"] = method
		out.Extra["power_state"] = state
		if d.Agent {
			out.Extra["agent"] = "true"
		}
		if method == methodInternal {
			_, err := p.run(ctx, t, "snapshot-internal", fmt.Sprintf(
				`virsh -q -c "$URI" snapshot-create-as --domain %s --name %s --description %s --atomic`,
				shellQuote(vm.ID), shellQuote(name), shellQuote(opts.Description)))
			if err != nil {
				return err
			}
		} else {
			consistency := p.settings.Consistency
			if opts.Quiesce {
				consistency = "freeze"
			}
			if state != "running" {
				consistency = "none" // nothing to freeze or pause
			}
			if _, err := p.run(ctx, t, "snapshot-storage", p.storageSnapshotScript(vm.ID, name, consistency, vols)); err != nil {
				return err
			}
			out.Extra["consistency"] = consistency
			for _, v := range vols {
				if v.ZFS != "" {
					out.Disks = append(out.Disks, snapshot.DiskSnapshot{DiskID: v.ZFS, SnapshotID: v.ZFS + "@" + name, Device: v.Target})
				} else {
					vg, _, _ := strings.Cut(v.LVM, "/")
					out.Disks = append(out.Disks, snapshot.DiskSnapshot{DiskID: v.LVM, SnapshotID: vg + "/" + name, Device: v.Target})
				}
			}
		}
		out.CreatedAt = time.Now().UTC()
		return nil
	})
	return out, err
}

// storageSnapshotScript freezes or pauses the guest, snapshots every
// volume, and undoes the freeze/pause from an EXIT trap, so the guest is
// thawed even if a snapshot command fails or the connection drops (the
// HUP/TERM traps turn those into a normal exit that runs the EXIT trap).
// All zvols go into one "zfs snapshot" command, which ZFS performs
// atomically.
func (p *Provider) storageSnapshotScript(uuid, name, consistency string, vols []volume) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "set -e\nU=%s\ntrap 'exit 1' HUP INT TERM\n", shellQuote(uuid))
	pause := `virsh -q -c "$URI" suspend "$U" >/dev/null; trap 'virsh -q -c "$URI" resume "$U" >/dev/null' EXIT`
	switch consistency {
	case "freeze":
		sb.WriteString(`timeout 60 virsh -q -c "$URI" domfsfreeze "$U" >/dev/null || { echo "guest agent could not freeze the file systems (is qemu-guest-agent running in the guest?)" >&2; exit 1; }` + "\n")
		sb.WriteString(`trap 'virsh -q -c "$URI" domfsthaw "$U" >/dev/null' EXIT` + "\n")
	case "auto":
		// If the freeze fails (no agent) we pause instead. The thaw in
		// the else branch covers a freeze that timed out on our side
		// but still happened in the guest; on an unfrozen guest it is
		// a harmless error.
		sb.WriteString(`if timeout 60 virsh -q -c "$URI" domfsfreeze "$U" >/dev/null 2>&1; then trap 'virsh -q -c "$URI" domfsthaw "$U" >/dev/null' EXIT; else virsh -q -c "$URI" domfsthaw "$U" >/dev/null 2>&1 || true; ` + pause + "; fi\n")
	case "suspend":
		sb.WriteString(pause + "\n")
	}
	var zfs []string
	for _, v := range vols {
		if v.ZFS != "" {
			zfs = append(zfs, shellQuote(v.ZFS+"@"+name))
		}
	}
	if len(zfs) > 0 {
		sb.WriteString("zfs snapshot " + strings.Join(zfs, " ") + "\n")
	}
	for _, v := range vols {
		if v.LVM == "" {
			continue
		}
		size := " -l " + shellQuote(p.settings.LVMSnapshotSize)
		if strings.ContainsAny(p.settings.LVMSnapshotSize, "bBsSkKmMgGtT") && !strings.Contains(p.settings.LVMSnapshotSize, "%") {
			size = " -L " + shellQuote(p.settings.LVMSnapshotSize)
		}
		if v.Thin {
			size = "" // thin snapshots share the pool; a size would make a thick one
		}
		fmt.Fprintf(&sb, "lvcreate -q -s -n %s%s %s >/dev/null\n", shellQuote(name), size, shellQuote(v.LVM))
	}
	sb.WriteString("echo ===PW-OK\n")
	return sb.String()
}

// ---- Revert ----

// Revert puts the disks back. Internal: virsh snapshot-revert (which also
// restores the RAM of a snapshot taken while running). Storage: checks
// that every snapshot still exists and, for ZFS, that no newer snapshot
// would be destroyed, then powers the VM off, rolls back / merges, and
// starts it again if it was running. The checks run before the VM is
// touched so a refused revert leaves the VM as it was.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	wasRunning := s.Extra["power_state"] == "running"
	return p.with(ctx, func(t transport.Transport) error {
		var err error
		if s.Extra["method"] == methodInternal {
			running := ""
			if wasRunning {
				running = " --running"
			}
			_, err = p.run(ctx, t, "revert-internal", fmt.Sprintf(`U=%s; N=%s
virsh -q -c "$URI" snapshot-info --domain "$U" --snapshotname "$N" >/dev/null
virsh -q -c "$URI" snapshot-revert --domain "$U" --snapshotname "$N"%s`, shellQuote(s.VM.ID), shellQuote(s.Name), running))
		} else {
			_, err = p.run(ctx, t, "revert-storage", p.storageRevertScript(s, wasRunning))
		}
		if err != nil {
			return err
		}
		if !wasRunning {
			return nil
		}
		return p.waitUp(ctx, t, s.VM.ID, s.Extra["agent"] == "true")
	})
}

// isZFS: ZFS snapshot ids are dataset@name; LVM names cannot contain '@'.
func isZFS(d snapshot.DiskSnapshot) bool { return strings.Contains(d.SnapshotID, "@") }

func (p *Provider) storageRevertScript(s snapshot.SnapshotRef, start bool) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "set -e\nU=%s\n", shellQuote(s.VM.ID))
	// 1. Checks, before anything is changed.
	for _, d := range s.Disks {
		if isZFS(d) {
			fmt.Fprintf(&sb, "zfs list -H -o name %[1]s >/dev/null 2>&1 || { echo \"snapshot \"%[1]s\" no longer exists\" >&2; exit 3; }\n", shellQuote(d.SnapshotID))
			if !p.settings.ForceRollback {
				fmt.Fprintf(&sb, "n=$(zfs list -H -t snapshot -o name -s createtxg -d 1 %s | tail -n 1)\n", shellQuote(d.DiskID))
				fmt.Fprintf(&sb, "[ \"$n\" = %[1]s ] || { echo \"newer snapshot $n exists on \"%[2]s\"; zfs rollback would destroy it (set force_rollback to allow)\" >&2; exit 3; }\n",
					shellQuote(d.SnapshotID), shellQuote(d.DiskID))
			}
		} else {
			fmt.Fprintf(&sb, "lvs %[1]s >/dev/null 2>&1 || { echo \"snapshot volume \"%[1]s\" no longer exists (an LVM snapshot is used up by a revert)\" >&2; exit 3; }\n", shellQuote(d.SnapshotID))
		}
	}
	// 2. Power off: a hard stop, like pulling the plug. We are about to
	// throw the disk contents away, so a clean shutdown buys nothing.
	sb.WriteString(`if [ "$(virsh -q -c "$URI" domstate "$U")" != "shut off" ]; then virsh -q -c "$URI" destroy "$U" >/dev/null; fi` + "\n")
	// 3. Roll back.
	for _, d := range s.Disks {
		if isZFS(d) {
			r := ""
			if p.settings.ForceRollback {
				r = "-r "
			}
			fmt.Fprintf(&sb, "zfs rollback %s%s\n", r, shellQuote(d.SnapshotID))
		} else {
			// lvconvert --merge copies the snapshot back into the origin
			// and removes the snapshot. With the VM off the origin is
			// closed, so it starts at once; if something still holds
			// the origin open LVM postpones the merge to the next
			// activation, which would boot the VM on the patched data,
			// so that is treated as a failure.
			fmt.Fprintf(&sb, "o=$(lvconvert -y --merge %s 2>&1) || { echo \"$o\" >&2; exit 1; }\n", shellQuote(d.SnapshotID))
			sb.WriteString("case \"$o\" in *elay*) echo \"merge postponed, origin still open: $o\" >&2; exit 4;; esac\n")
		}
	}
	if start {
		sb.WriteString(`virsh -q -c "$URI" start "$U" >/dev/null` + "\n")
	}
	sb.WriteString("echo ===PW-OK\n")
	return sb.String()
}

// waitUp polls until the domain is running and, if it had a guest agent
// at snapshot time, the agent answers guest-ping (the closest libvirt has
// to Hyper-V's heartbeat: the guest has booted far enough to run
// services).
func (p *Provider) waitUp(ctx context.Context, t transport.Transport, uuid string, agent bool) error {
	if p.settings.SkipAgentWait {
		agent = false
	}
	wctx, cancel := context.WithTimeout(ctx, p.agentTimeout)
	defer cancel()
	err := snapshot.Poll(wctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		out, err := p.run(ctx, t, "status", fmt.Sprintf(`U=%s
virsh -q -c "$URI" domstate "$U"
if [ %s = yes ]; then timeout 10 virsh -q -c "$URI" qemu-agent-command "$U" '{"execute":"guest-ping"}' >/dev/null 2>&1 && echo agent-ok; fi
true`, shellQuote(uuid), map[bool]string{true: "yes", false: "no"}[agent]))
		if err != nil {
			return false, err
		}
		lines := strings.Fields(out)
		running := len(lines) > 0 && lines[0] == "running"
		return running && (!agent || strings.Contains(out, "agent-ok")), nil
	})
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return fmt.Errorf("kvm: %w (%s, waited %s)", ErrAgentTimeout, uuid, p.agentTimeout)
	}
	return err
}

// ---- Delete ----

// Delete removes the snapshot. Every command is guarded by an existence
// check, so deleting twice (or after an LVM merge used the snapshot up,
// or after the domain was undefined) succeeds.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	var sb strings.Builder
	if s.Extra["method"] == methodInternal {
		fmt.Fprintf(&sb, `U=%s; N=%s
if virsh -q -c "$URI" snapshot-info --domain "$U" --snapshotname "$N" >/dev/null 2>&1; then virsh -q -c "$URI" snapshot-delete --domain "$U" --snapshotname "$N" >/dev/null; fi`,
			shellQuote(s.VM.ID), shellQuote(s.Name))
	} else {
		sb.WriteString("set -e\n")
		for _, d := range s.Disks {
			q := shellQuote(d.SnapshotID)
			if isZFS(d) {
				fmt.Fprintf(&sb, "if zfs list -H -o name %[1]s >/dev/null 2>&1; then zfs destroy %[1]s; fi\n", q)
			} else {
				fmt.Fprintf(&sb, "if lvs %[1]s >/dev/null 2>&1; then lvremove -q -y %[1]s >/dev/null; fi\n", q)
			}
		}
	}
	return p.with(ctx, func(t transport.Transport) error {
		_, err := p.run(ctx, t, "delete", sb.String())
		return err
	})
}
