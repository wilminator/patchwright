//go:build !linux && !windows

package agent

func spawnDetached(exe string, args []string, elev Elevation, unitPrefix string) error {
	return errUnsupported
}

// CleanupService is unsupported off Linux and Windows.
func CleanupService(o UninstallOptions) error { return errUnsupported }

// ScheduleOwnDeletion is a no-op off Windows.
func ScheduleOwnDeletion() {}
