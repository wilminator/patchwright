package deploy

import (
	"context"
	"embed"
	"fmt"
)

// Built-in scripts: ready-made drain, capture, validation and resume
// scripts that ship with Patchwright. They are seeded into the same
// versioned script store as admin-written ones (so group and plan
// pickers need no special case) but are read-only: PUT and DELETE are
// refused, and an admin who wants to change one makes a copy. A new
// Patchwright release that changes a built-in adds a new version, so a plan
// pinned to version N keeps running exactly what it reviewed.

//go:embed builtin/*.sh builtin/*.ps1
var builtinFS embed.FS

// Script roles, used to filter pickers. User-written scripts may have none.
const (
	RoleDrain      = "drain"
	RoleCapture    = "capture"
	RoleValidation = "validation"
	RoleResume     = "resume"
)

// BuiltinScript describes one shipped script.
type BuiltinScript struct {
	Key         string // stable id, also the file name without extension
	Name        string
	Role        string
	OSFamily    string
	Shell       ScriptShell
	TimeoutSec  int
	Description string
}

// BuiltinScripts lists every shipped script.
var BuiltinScripts = []BuiltinScript{
	{"linux-capture-state", "Built-in: Linux - capture state before reboot", RoleCapture, "linux", ShellPOSIX, 120,
		"Saves the active systemd services, failed units and listening TCP/UDP ports on the host. Use as a plan's capture script; pairs with the captured-state validation."},
	{"linux-validate-captured-state", "Built-in: Linux - validate against captured state", RoleValidation, "linux", ShellPOSIX, 900,
		"After the reboot, waits until every service that was active and every port that was listening is back and no new unit has failed."},
	{"linux-validate-expected-state", "Built-in: Linux - validate expected services and ports", RoleValidation, "linux", ShellPOSIX, 900,
		"Passes only when the services and TCP/UDP ports you list (copy and edit) are active and listening. Needs no capture."},
	{"linux-drain-generic", "Built-in: Linux - drain (generic)", RoleDrain, "linux", ShellPOSIX, 600,
		"Marker file, load balancer hook and service stop before the reboot. A no-op until you copy it and fill in settings."},
	{"linux-resume-generic", "Built-in: Linux - resume (generic)", RoleResume, "linux", ShellPOSIX, 600,
		"Starts services, runs a load balancer hook and removes the marker file after validation. A no-op until configured."},
	{"linux-drain-pacemaker", "Built-in: Linux - drain (Pacemaker standby)", RoleDrain, "linux", ShellPOSIX, 900,
		"Puts the node in Pacemaker standby (pcs or crm) and waits until its resources have moved away."},
	{"linux-resume-pacemaker", "Built-in: Linux - resume (Pacemaker unstandby)", RoleResume, "linux", ShellPOSIX, 300,
		"Takes the node out of Pacemaker standby."},
	{"windows-capture-state", "Built-in: Windows - capture state before reboot", RoleCapture, "windows", ShellPowerShell, 120,
		"Saves the running Automatic services and listening TCP/UDP ports on the host. Use as a plan's capture script."},
	{"windows-validate-after-reboot", "Built-in: Windows - validate after reboot", RoleValidation, "windows", ShellPowerShell, 1200,
		"Waits until every Automatic-start service is running (and, if state was captured, every earlier service and TCP port is back)."},
	{"windows-validate-expected-state", "Built-in: Windows - validate expected services and ports", RoleValidation, "windows", ShellPowerShell, 1200,
		"Passes only when the services and ports you list (copy and edit) are running and listening. Needs no capture."},
	{"windows-drain-generic", "Built-in: Windows - drain (generic)", RoleDrain, "windows", ShellPowerShell, 600,
		"Marker file, hook and service stop before the reboot. A no-op until you copy it and fill in settings."},
	{"windows-resume-generic", "Built-in: Windows - resume (generic)", RoleResume, "windows", ShellPowerShell, 600,
		"Starts services, runs a hook and removes the marker file after validation. A no-op until configured."},
	{"windows-drain-failover-cluster", "Built-in: Windows - drain (Failover Cluster node)", RoleDrain, "windows", ShellPowerShell, 1800,
		"Suspend-ClusterNode -Drain -Wait, then checks that no role is left on the node."},
	{"windows-resume-failover-cluster", "Built-in: Windows - resume (Failover Cluster node)", RoleResume, "windows", ShellPowerShell, 900,
		"Resume-ClusterNode -Failback Immediate and waits for the node to be Up."},
}

// Source returns the script text of a built-in.
func (b BuiltinScript) Source() (string, error) {
	ext := ".sh"
	if b.Shell == ShellPowerShell {
		ext = ".ps1"
	}
	data, err := builtinFS.ReadFile("builtin/" + b.Key + ext)
	if err != nil {
		return "", fmt.Errorf("built-in script %s: %w", b.Key, err)
	}
	return string(data), nil
}

// SeedBuiltinScripts inserts or updates every built-in in repo. It is
// idempotent and runs at every start.
func SeedBuiltinScripts(ctx context.Context, repo Repo) error {
	for _, b := range BuiltinScripts {
		src, err := b.Source()
		if err != nil {
			return err
		}
		s := ValidationScript{Name: b.Name, Role: b.Role, Description: b.Description, OSFamily: b.OSFamily,
			Shell: b.Shell, Script: src, TimeoutSec: b.TimeoutSec, CreatedBy: "patchwright", BuiltinKey: b.Key}
		if err := repo.UpsertBuiltinScript(ctx, s); err != nil {
			return fmt.Errorf("seed built-in script %s: %w", b.Key, err)
		}
	}
	return nil
}
