package agent

import "time"

// bootTime is when this host last booted (zero if unknown).
func bootTime() time.Time { return hostBootTime() }

// rebootNeeded reports a pending reboot, or nil when the agent cannot tell.
func rebootNeeded() *bool { return hostRebootNeeded() }
