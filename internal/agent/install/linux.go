package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// Linux defaults.
const (
	LinuxUser       = "patchwright"
	LinuxBinary     = "/usr/local/bin/patchwright-agent"
	LinuxConfigDir  = "/etc/patchwright-agent"
	LinuxStateDir   = "/var/lib/patchwright-agent"
	LinuxShimDir    = "/usr/local/lib/patchwright-agent/sudo-shims"
	LinuxUnitPath   = "/etc/systemd/system/patchwright-agent.service"
	LinuxUnitName   = "patchwright-agent.service"
	LinuxSudoersDir = "/etc/sudoers.d"
	// The sudoers file name must not contain a dot: sudo silently skips
	// files in sudoers.d whose names contain "." or end in "~" (so editor
	// backups are never loaded). We rely on that for the temp file below.
	LinuxSudoersFile = LinuxSudoersDir + "/patchwright"
	linuxSudoersTmp  = LinuxSudoersDir + "/.patchwright.tmp"

	// LinuxUpdaterBinary is the short-lived copy of a new agent that
	// performs a self-update (agent.ScheduleUpdate).
	LinuxUpdaterBinary = LinuxBinary + LinuxUpdaterSuffix
	LinuxUpdaterSuffix = ".update"
)

// LinuxOptions configures a Linux install. The zero value of every field
// means "use the default".
type LinuxOptions struct {
	Binary    string
	ConfigDir string
	StateDir  string
	ShimDir   string
	User      string
	RunAs     string // RunAsService (default) or RunAsRoot
	SudoMode  string // SudoFull (default) or SudoRestricted
	// omitRequiretty drops the `!requiretty` default. writeSudoers sets it
	// when the host's sudo rejects that setting: sudo-rs (the default sudo
	// on newer Ubuntu releases) has no requiretty and treats it as a
	// syntax error, while classic sudo on old RHEL needs it.
	omitRequiretty bool
	// Previous is the record of an earlier install, if any, so a reinstall
	// remembers that the account is ours to delete on uninstall.
	Previous *Record
}

func (o LinuxOptions) withDefaults() LinuxOptions {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&o.Binary, LinuxBinary)
	def(&o.ConfigDir, LinuxConfigDir)
	def(&o.StateDir, LinuxStateDir)
	def(&o.ShimDir, LinuxShimDir)
	def(&o.User, LinuxUser)
	def(&o.RunAs, RunAsService)
	def(&o.SudoMode, SudoFull)
	return o
}

// Validate rejects unknown option values.
func (o LinuxOptions) Validate() error {
	o = o.withDefaults()
	if o.RunAs != RunAsService && o.RunAs != RunAsRoot {
		return fmt.Errorf("--run-as must be %q or %q on Linux", RunAsService, RunAsRoot)
	}
	if o.SudoMode != SudoFull && o.SudoMode != SudoRestricted {
		return fmt.Errorf("--sudo-mode must be %q or %q", SudoFull, SudoRestricted)
	}
	if o.RunAs == RunAsRoot && o.SudoMode == SudoRestricted {
		return errors.New("--sudo-mode=restricted only applies to --run-as=service")
	}
	return nil
}

// SystemdUnit renders the unit file.
//
// Hardening: systemd can sandbox a service (ProtectSystem, PrivateTmp,
// NoNewPrivileges, ...), and for a typical network daemon you should. But
// every restriction in the unit applies to *everything the service starts*,
// including the root processes sudo launches. So:
//
//   - NoNewPrivileges=yes would stop sudo from working at all: it forbids
//     gaining privileges through setuid binaries, which is exactly what sudo
//     is.
//   - ProtectSystem=strict/full makes /usr, /boot and /etc read-only, so
//     apt/dnf/zypper could not install anything or update the kernel.
//   - ProtectHome, PrivateTmp, ProtectKernelModules/Tunables: package
//     scripts legitimately touch /root, shared /tmp, run modprobe/depmod
//     and write /proc/sys (sysctl --system).
//   - RestrictSUIDSGID=yes would stop packages from installing setuid
//     binaries (passwd, sudo itself).
//
// The real isolation is the unprivileged account; the unit keeps only
// settings that cannot break a package manager.
func SystemdUnit(o LinuxOptions) string {
	o = o.withDefaults()
	var b strings.Builder
	b.WriteString(`# Installed by patchwright-agent install. Do not edit; reinstall instead.
# See docs/agent.md for why most systemd sandboxing is deliberately off.
[Unit]
Description=Patchwright agent
Documentation=https://github.com/wilminator/patchwright/blob/main/docs/agent.md
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
`)
	if o.RunAs == RunAsService {
		fmt.Fprintf(&b, "User=%s\nGroup=%s\n", o.User, o.User)
		fmt.Fprintf(&b, "WorkingDirectory=%s\nEnvironment=HOME=%s\n", o.StateDir, o.StateDir)
	}
	fmt.Fprintf(&b, "ExecStart=%s run --config-dir %s\n", o.Binary, o.ConfigDir)
	b.WriteString(`Restart=always
RestartSec=5
# Exit code 3 means "re-enrollment required" (revoked, or the certificate
# expired beyond the gateway's grace window): restarting cannot fix that.
RestartPreventExitStatus=3
# Only the agent process is stopped on restart; an in-flight package upgrade
# (which may be replacing this very binary) keeps running to completion.
KillMode=process
# New files are not world-readable.
UMask=0027
`)
	if o.RunAs == RunAsService {
		b.WriteString(`# sudo is a setuid program; NoNewPrivileges=yes would disable it.
NoNewPrivileges=no
`)
	}
	b.WriteString(`# Package managers write /usr, /boot, /etc and /var, and their scripts use
# /root, /tmp, kernel modules and sysctl. These protections would apply to
# the root commands started through sudo too, so they must stay off.
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
`)
	if o.RunAs == RunAsRoot {
		// With User= set, systemd 252 and older (RHEL 9, Rocky 9) treat
		// these two as implying NoNewPrivileges=yes, even next to an explicit
		// NoNewPrivileges=no, and sudo stops working. So only the root unit
		// keeps them.
		b.WriteString(`# Safe: nothing a package manager does depends on these.
LockPersonality=yes
RestrictRealtime=yes
`)
	}
	b.WriteString(`
[Install]
WantedBy=multi-user.target
`)
	return b.String()
}

// RestrictedCommand is one entry of the restricted sudo allow-list.
type RestrictedCommand struct {
	Name string // looked up on PATH at install time
	Args string // "" = any arguments; otherwise the exact arguments allowed
}

// RestrictedCommands is the --sudo-mode=restricted allow-list: what the
// server's OS drivers elevate today (docs/agent.md lists what stops
// working). Commands not present on the host are left out of the rules.
var RestrictedCommands = []RestrictedCommand{
	{Name: "apt-get"},
	{Name: "dpkg"},
	{Name: "dnf"},
	{Name: "yum"},
	{Name: "rpm"},
	{Name: "zypper"},
	{Name: "needs-restarting"},
	{Name: "systemctl", Args: "reboot"},
	{Name: "shutdown"},
}

// restrictedEnv are variables the OS drivers export before calling the
// package manager. sudo clears the environment by default, so they must be
// whitelisted or apt would start asking debconf questions.
const restrictedEnv = "DEBIAN_FRONTEND NEEDRESTART_MODE LC_ALL"

// Sudoers renders /etc/sudoers.d/patchwright. paths maps a restricted
// command name to its absolute path on this host (only used in restricted
// mode; missing names are skipped).
func Sudoers(o LinuxOptions, paths map[string]string) string {
	o = o.withDefaults()
	var b strings.Builder
	b.WriteString("# Installed by patchwright-agent install. Do not edit; reinstall instead.\n")
	fmt.Fprintf(&b, "# %q is a locked system account with no login shell, so only the\n", o.User)
	b.WriteString("# patchwright-agent service (and root) can act as it. See docs/agent.md.\n")
	// requiretty (old RHEL/CentOS default) would refuse every sudo from a
	// service, which has no terminal.
	if !o.omitRequiretty {
		fmt.Fprintf(&b, "Defaults:%s !requiretty\n", o.User)
	}
	if o.SudoMode != SudoRestricted {
		b.WriteString("# Full mode: the agent runs arbitrary patch, validation and deploy\n")
		b.WriteString("# scripts from the server, so it may run anything as root.\n")
		fmt.Fprintf(&b, "%s ALL=(root) NOPASSWD: ALL\n", o.User)
		return b.String()
	}
	fmt.Fprintf(&b, "Defaults:%s env_keep += \"%s\"\n", o.User, restrictedEnv)
	b.WriteString("# Restricted mode: only package managers and reboot. Note that a\n")
	b.WriteString("# package manager running as root can still be made to run arbitrary\n")
	b.WriteString("# code (hooks, scriptlets), so this limits mistakes, not a determined attacker.\n")
	var cmds []string
	for _, c := range RestrictedCommands {
		p := paths[c.Name]
		if p == "" {
			continue
		}
		if c.Args != "" {
			p += " " + c.Args
		}
		cmds = append(cmds, p)
	}
	if len(cmds) == 0 {
		b.WriteString("# (no supported package manager found on this host)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%s ALL=(root) NOPASSWD: %s\n", o.User, strings.Join(cmds, ", \\\n    "))
	return b.String()
}

// Shim renders the restricted-mode wrapper installed as ShimDir/<name>.
// The agent puts ShimDir first on PATH for Sudo requests, so a driver
// script that says `apt-get install ...` reaches this wrapper. `sudo -n -l
// CMD ARGS` asks sudo whether that exact invocation is allowed without
// running it; if so we elevate, otherwise we run the real command
// unprivileged (e.g. `systemctl is-active foo` is fine without root).
func Shim(realPath string) string {
	q := shQuote(realPath)
	return "#!/bin/sh\n" +
		"# Installed by patchwright-agent install (--sudo-mode=restricted).\n" +
		"if sudo -n -l " + q + " \"$@\" >/dev/null 2>&1; then\n" +
		"  exec sudo -n " + q + " \"$@\"\n" +
		"fi\n" +
		"exec " + q + " \"$@\"\n"
}

// LinuxTools says which account-management tools a host has. Distros differ:
// glibc distros (Debian, RHEL, SUSE) ship shadow-utils (useradd), while
// BusyBox-based systems (Alpine) only have adduser/addgroup with different
// flags.
type LinuxTools struct {
	Useradd  bool
	Groupadd bool
	Adduser  bool // BusyBox adduser
	Addgroup bool // BusyBox addgroup
	Usermod  bool
	Nologin  string // path of nologin (or /bin/false)
}

// AccountCommands returns the commands that create the service account.
// groupExists/userExists skip steps on reinstall.
//
// Flags are spelled in their short, long-standing forms (-r, -g, -M, -d,
// -s, -c) because older SUSE "pwdutils" useradd lacks newer long options
// such as --user-group. The group is created explicitly for the same reason.
func AccountCommands(o LinuxOptions, t LinuxTools, groupExists, userExists bool) ([][]string, error) {
	o = o.withDefaults()
	var cmds [][]string
	comment := "Patchwright agent"
	switch {
	case t.Useradd && t.Groupadd:
		if !groupExists {
			cmds = append(cmds, []string{"groupadd", "-r", o.User})
		}
		if !userExists {
			// -r system account (low UID, no aging), -M no home created
			// (we create StateDir ourselves with tight permissions).
			cmds = append(cmds, []string{"useradd", "-r", "-g", o.User, "-M", "-d", o.StateDir, "-s", t.Nologin, "-c", comment, o.User})
		}
	case t.Adduser && t.Addgroup:
		if !groupExists {
			cmds = append(cmds, []string{"addgroup", "-S", o.User})
		}
		if !userExists {
			// BusyBox: -S system, -D no password, -H no home dir.
			cmds = append(cmds, []string{"adduser", "-S", "-D", "-H", "-h", o.StateDir, "-s", t.Nologin, "-g", comment, "-G", o.User, o.User})
		}
	default:
		return nil, errors.New("neither useradd/groupadd nor adduser/addgroup found; create the account yourself or use --run-as=root")
	}
	// Lock the password even if the account already existed: "!" in
	// /etc/shadow means no password can ever match, so nobody can log in
	// as it or `su` to it. (sudo rules for the account do not need one.)
	if t.Usermod {
		cmds = append(cmds, []string{"usermod", "-L", "-s", t.Nologin, o.User})
	} else {
		cmds = append(cmds, []string{"passwd", "-l", o.User})
	}
	return cmds, nil
}

// LinuxHost is every side effect InstallLinux/UninstallLinux needs.
type LinuxHost interface {
	LookPath(name string) (string, error)
	// Run runs a command and returns an error including its output.
	Run(name string, args ...string) error
	UserExists(name string) bool
	GroupExists(name string) bool
	MkdirAll(path string, mode fs.FileMode) error
	// WriteFile writes atomically (temp file + rename) with mode.
	WriteFile(path string, data []byte, mode fs.FileMode) error
	Rename(from, to string) error
	// Remove and RemoveAll ignore "does not exist".
	Remove(path string) error
	RemoveAll(path string) error
	Warn(msg string)
}

// InstallLinux performs the install after the binary is in place and the
// agent is enrolled (the identity files exist in ConfigDir). It returns the
// record it wrote.
func InstallLinux(h LinuxHost, o LinuxOptions) (*Record, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	o = o.withDefaults()
	if _, err := h.LookPath("systemctl"); err != nil {
		return nil, errors.New("systemd (systemctl) not found; run `patchwright-agent run` under your own supervisor")
	}
	rec := &Record{OS: "linux", RunAs: o.RunAs}
	// Stop a running copy first so it cannot write into the config dir
	// while we change its ownership. Fine if it is not installed.
	_ = h.Run("systemctl", "stop", LinuxUnitName)

	if o.RunAs == RunAsService {
		if _, err := h.LookPath("sudo"); err != nil {
			return nil, errors.New("sudo is not installed; install it (the service account elevates with sudo) or use --run-as=root")
		}
		created, err := ensureLinuxAccount(h, o)
		if err != nil {
			return nil, err
		}
		rec.Account, rec.Created, rec.SudoMode, rec.StateDir = o.User, created, o.SudoMode, o.StateDir
		if err := writeSudoers(h, o, rec); err != nil {
			return nil, err
		}
	} else {
		rec.Account = "root"
		// Switching back to root: drop any rules left by a previous install.
		if err := h.Remove(LinuxSudoersFile); err != nil {
			return nil, err
		}
		if err := h.RemoveAll(o.ShimDir); err != nil {
			return nil, err
		}
	}

	if err := h.WriteFile(path.Join(o.ConfigDir, RecordFile), rec.Marshal(), 0o600); err != nil {
		return nil, err
	}
	if o.RunAs == RunAsService {
		// The agent must own its identity: it rewrites agent.crt on renewal
		// and agent.json via temp file + rename in the same directory.
		// 0750 on the dir and 0600 on the key keep other users out.
		owner := o.User + ":" + o.User
		for _, c := range [][]string{
			{"chown", "-R", owner, o.ConfigDir},
			{"chmod", "0750", o.ConfigDir},
			{"chmod", "0600", path.Join(o.ConfigDir, "agent.key")},
		} {
			if err := h.Run(c[0], c[1:]...); err != nil {
				return nil, err
			}
		}
	}

	if err := h.WriteFile(LinuxUnitPath, []byte(SystemdUnit(o)), 0o644); err != nil {
		return nil, err
	}
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", LinuxUnitName},
		// restart (not start) so a reinstall picks up the new binary/identity.
		{"restart", LinuxUnitName},
	} {
		if err := h.Run("systemctl", args...); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

func ensureLinuxAccount(h LinuxHost, o LinuxOptions) (created bool, err error) {
	t := LinuxTools{Nologin: "/bin/false"}
	has := func(n string) bool { _, err := h.LookPath(n); return err == nil }
	t.Useradd, t.Groupadd, t.Adduser, t.Addgroup, t.Usermod = has("useradd"), has("groupadd"), has("adduser"), has("addgroup"), has("usermod")
	for _, p := range []string{"nologin", "/usr/sbin/nologin", "/sbin/nologin"} {
		if lp, err := h.LookPath(p); err == nil {
			t.Nologin = lp
			break
		}
	}
	userExists := h.UserExists(o.User)
	cmds, err := AccountCommands(o, t, h.GroupExists(o.User), userExists)
	if err != nil {
		return false, err
	}
	for _, c := range cmds {
		if err := h.Run(c[0], c[1:]...); err != nil {
			return false, fmt.Errorf("create account %s: %w", o.User, err)
		}
	}
	if err := h.MkdirAll(o.StateDir, 0o750); err != nil {
		return false, err
	}
	if err := h.Run("chown", o.User+":"+o.User, o.StateDir); err != nil {
		return false, err
	}
	if err := h.Run("chmod", "0750", o.StateDir); err != nil {
		return false, err
	}
	prevCreated := o.Previous != nil && o.Previous.Created && o.Previous.Account == o.User
	return !userExists || prevCreated, nil
}

// writeSudoers installs the sudoers rules safely. A syntax error in any
// sudoers file disables sudo for *everyone* on the machine, so we never
// write the real file directly: we write a temp file (ignored by sudo
// because its name contains a dot), have `visudo -cf` check it, and only
// then rename it into place. rename is atomic, so sudo never sees a
// half-written file.
func writeSudoers(h LinuxHost, o LinuxOptions, rec *Record) error {
	paths := map[string]string{}
	if o.SudoMode == SudoRestricted {
		if err := h.RemoveAll(o.ShimDir); err != nil {
			return err
		}
		// Root-owned 0755: the agent can run the shims but not alter them.
		if err := h.MkdirAll(o.ShimDir, 0o755); err != nil {
			return err
		}
		for _, c := range RestrictedCommands {
			p, err := h.LookPath(c.Name)
			if err != nil {
				continue
			}
			paths[c.Name] = p
			if err := h.WriteFile(path.Join(o.ShimDir, c.Name), []byte(Shim(p)), 0o755); err != nil {
				return err
			}
		}
		rec.ShimDir = o.ShimDir
	} else if err := h.RemoveAll(o.ShimDir); err != nil {
		return err
	}
	visudo, err := h.LookPath("visudo")
	if err != nil {
		return errors.New("visudo not found; cannot validate the sudoers rules")
	}
	if err := h.MkdirAll(LinuxSudoersDir, 0o750); err != nil {
		return err
	}
	validate := func(o LinuxOptions) error {
		if err := h.WriteFile(linuxSudoersTmp, []byte(Sudoers(o, paths)), 0o440); err != nil {
			return err
		}
		return h.Run(visudo, "-cf", linuxSudoersTmp)
	}
	if err := validate(o); err != nil {
		// Retry without `!requiretty` for sudo implementations (sudo-rs)
		// that don't know the setting; they never require a tty anyway.
		o.omitRequiretty = true
		if err2 := validate(o); err2 != nil {
			_ = h.Remove(linuxSudoersTmp)
			return fmt.Errorf("generated sudoers rules failed validation: %w", err)
		}
		h.Warn("this sudo does not support requiretty (e.g. sudo-rs); installed the rules without it")
	}
	if err := h.Rename(linuxSudoersTmp, LinuxSudoersFile); err != nil {
		return err
	}
	h.Warn("sudo rules installed in " + LinuxSudoersFile + "; they take effect only if /etc/sudoers includes /etc/sudoers.d (the default on supported distros)")
	return nil
}

// UninstallLinux removes the service, sudo rules, shims and (if install
// created it) the account and its state directory. rec may be nil for
// agents installed before install records existed. The binary and config
// directory are handled by the caller.
func UninstallLinux(h LinuxHost, rec *Record) error {
	if rec == nil {
		rec = &Record{OS: "linux", RunAs: RunAsRoot}
	}
	_ = h.Run("systemctl", "disable", "--now", LinuxUnitName) // fine if never installed
	if err := h.Remove(LinuxUnitPath); err != nil {
		return err
	}
	_ = h.Run("systemctl", "daemon-reload")
	if err := h.Remove(LinuxSudoersFile); err != nil {
		return err
	}
	if rec.ShimDir != "" && rec.ShimDir != LinuxShimDir {
		if err := h.RemoveAll(rec.ShimDir); err != nil {
			return err
		}
	}
	// The default shim dir's parent is ours too (/usr/local/lib/patchwright-agent).
	if err := h.RemoveAll(path.Dir(LinuxShimDir)); err != nil {
		return err
	}
	if rec.RunAs == RunAsService && rec.Created && rec.Account != "" && rec.Account != "root" {
		var err error
		if _, lerr := h.LookPath("userdel"); lerr == nil {
			// userdel also removes the account's primary group when it has
			// the same name and no other members (USERGROUPS_ENAB).
			err = h.Run("userdel", rec.Account)
			if err == nil && h.GroupExists(rec.Account) {
				if _, gerr := h.LookPath("groupdel"); gerr == nil {
					err = h.Run("groupdel", rec.Account)
				}
			}
		} else {
			err = h.Run("deluser", rec.Account)
			if err == nil && h.GroupExists(rec.Account) {
				err = h.Run("delgroup", rec.Account)
			}
		}
		if err != nil {
			return fmt.Errorf("remove account %s: %w", rec.Account, err)
		}
		if rec.StateDir != "" {
			if err := h.RemoveAll(rec.StateDir); err != nil {
				return err
			}
		}
	}
	return nil
}

// shQuote wraps s in single quotes for POSIX sh.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
