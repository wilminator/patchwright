package install

// The names under which a removal by the server waits to run (see
// agent.ScheduleSelfUninstall).
const (
	// LinuxUninstallUnitPrefix starts the name of the transient systemd unit.
	LinuxUninstallUnitPrefix = "patchwright-agent-uninstall-"
	// WindowsUninstallerPrefix starts the name of the uninstaller's copy of
	// the agent executable.
	WindowsUninstallerPrefix = "patchwright-uninstall-"
)

// CancelLinuxPendingUninstall stops an uninstall the server scheduled that
// has not finished. It must run before a new install enrolls: otherwise the
// old uninstaller removes the new agent a few seconds later.
func CancelLinuxPendingUninstall(h LinuxHost) {
	if _, err := h.LookPath("systemctl"); err == nil {
		// Succeeds when no unit matches.
		if err := h.Run("systemctl", "stop", LinuxUninstallUnitPrefix+"*.service"); err != nil {
			h.Warn("could not stop a pending uninstall: " + err.Error())
		}
	}
	// Without systemd-run the uninstaller is a plain process. --delay is
	// only passed to a scheduled one, never to an uninstall run by hand.
	// pkill fails when nothing matches.
	if _, err := h.LookPath("pkill"); err == nil {
		_ = h.Run("pkill", "-f", "patchwright-agent uninstall --config-dir .* --delay ")
	}
}

// CancelWindowsPendingUninstall is CancelLinuxPendingUninstall for Windows.
func CancelWindowsPendingUninstall(h WindowsHost) {
	if err := h.StopProcesses(WindowsUninstallerPrefix); err != nil {
		h.Warn("could not stop a pending uninstall: " + err.Error())
	}
}
