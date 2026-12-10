//go:build windows

package agent

import "os/exec"

const isWindows = true

// setProcessGroup is a no-op on Windows; exec.CommandContext kills the
// PowerShell process itself. Killing the full tree would need a Job Object,
// which is a reasonable follow-up.
func setProcessGroup(cmd *exec.Cmd, viaSudo bool) {}
