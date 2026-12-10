// Package agentcleanup embeds the standalone agent cleanup scripts so the
// server's remove_agent job runs exactly the text an admin would run by
// hand (one source of truth; see docs/agent.md "Removing the agent").
//
// The scripts live next to this file as plain files so they can be copied
// to a host and run without Patchwright at all.
package agentcleanup

import (
	_ "embed"
	"strings"
)

//go:embed cleanup-linux.sh
var Linux string

//go:embed cleanup-windows.ps1
var Windows string

// Options select what the scripts remove beyond the service, rights and
// binary.
type Options struct {
	Purge       bool // delete identity/config/logs
	KeepAccount bool // keep the service account
}

// LinuxScript returns cleanup-linux.sh with its options baked in. The
// server runs scripts as `sh -c SCRIPT`, which has no argv, so the options
// are set with a leading `set --` that fills "$@" before the script's own
// argument loop reads it.
func LinuxScript(o Options) string {
	var args []string
	if o.Purge {
		args = append(args, "--purge")
	}
	if o.KeepAccount {
		args = append(args, "--keep-account")
	}
	return "set -- " + strings.Join(args, " ") + "\n" + Linux
}

// WindowsScript returns cleanup-windows.ps1 wrapped in a script block that
// is invoked with the switches. The file starts with a param() block,
// which must be the first statement of a script or script block; wrapping
// it as `& { ...file... } -Purge` keeps the file text unchanged.
func WindowsScript(o Options) string {
	var args []string
	if o.Purge {
		args = append(args, "-Purge")
	}
	if o.KeepAccount {
		args = append(args, "-KeepAccount")
	}
	return "& {\n" + Windows + "\n} " + strings.Join(args, " ") + "\n"
}
