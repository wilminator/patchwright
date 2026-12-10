// Package install turns patchwright-agent into a system service running
// under its own isolated account, and removes it again.
//
// # Why a dedicated account
//
// The agent holds a client certificate that lets it act for this machine
// and it talks to the network all day. Running that long-lived process as
// root (Linux) or LocalSystem (Windows) means any bug in the TLS, yamux or
// JSON handling is instantly a root compromise. A dedicated account limits
// what a compromised agent process can do *by itself*, makes its actions
// show up under a clear name in logs and audit trails, and gives admins one
// thing to disable or monitor. Elevation still exists, because patching is
// inherently a root/administrator activity, but it goes through a named,
// logged door: sudo on Linux, the service's admin token on Windows. See
// docs/agent.md for the full model and its trade-offs.
//
// # How the code is organised
//
// Everything that decides *what* to do is pure: the systemd unit text, the
// sudoers rules, the shell commands that create the account, the Windows
// rights list, the install record. Those are golden-tested.
//
// Everything that *does* something goes through a small interface
// (LinuxHost, WindowsHost). The real implementations live in the
// build-tagged *_host.go files; tests use fakes that record each call, so
// the full install and uninstall sequences can be checked on any OS
// without root.
package install
