# Supported platforms

This page lists every operating system Patchwright knows how to patch, how
it does it, and how well that is tested. It was last checked in December
2026. Vendor support dates move; when a date matters to you, confirm it on
the vendor's lifecycle page.

## How to read this page

- **Driver**: which Patchwright driver runs on the target (see
  `internal/osdriver`). `DriverFor` picks it from `/etc/os-release` on
  Linux; Windows is detected with `Win32_OperatingSystem`.
- **Security metadata**: whether the vendor publishes data that lets us
  mark an update as a security fix (and with what severity). Without it,
  "security only" installs install nothing, because no update is flagged.
- **Reboot detection**: how `RebootRequired` decides a reboot is pending.
- **Tested**: *fixtures* means the parsers are tested against captured or
  representative command output in `internal/osdriver/testdata`. *Live*
  means we ran it against a real machine. **Every row is fixtures
  only.** None has been run against a live machine.
- **Support status**: *Standard* = normal vendor updates. *ESM / ELS /
  LTSS / ELTS / ESU* = paid extended programs that still ship security
  fixes, usually only to subscribers. *EOL* = no updates at all; we still
  detect and scan the OS, but there will be nothing new to install.

## Supported and "might work"

Patchwright is developed and tested against the versions in the tables
below while their vendor supports them (paid extended programs count). Any
other version is managed too when it has the tools our patching process
uses (apt, yum, dnf, zypper, or the Windows Update Agent), but it might
work, with no guarantee: for example Ubuntu interim releases, older Fedora,
Amazon Linux 1, Windows Server 2012 R2, or a distribution that is only
recognised through `ID_LIKE`. Such a server shows an **unsupported**
badge in the server list and a warning on its page, and every scan and
agent deployment writes the same warning in its job log. The agent installs
on old Windows the same way, with a warning.

![Server list with an unsupported badge on Windows Server 2012 R2](images/servers-unsupported.png)

![Server page with the unsupported warning under the OS](images/server-unsupported.png)

Not managed at all: image-based systems (below), which our patching process
cannot change, and Linux without `/etc/os-release` (for example RHEL and
CentOS 6), which detection needs.

The list lives in `internal/osdriver/support.go` (`SupportFor`), with the
date each version's support ends, so a version turns "might work" on its
own when its vendor support ends.

## Linux

| OS | Versions | Driver | Security metadata | Reboot detection | Tested | Support status (Dec 2026) |
|---|---|---|---|---|---|---|
| Ubuntu LTS | 18.04, 20.04, 22.04, 24.04, 26.04 | apt | Yes: `-security` pockets; ESM pockets `*-infra-security`, `*-apps-security`. No severity. | `/var/run/reboot-required`, then running vs newest kernel | fixtures | 22.04, 24.04, 26.04 standard. 18.04 and 20.04 ESM only (Ubuntu Pro). |
| Debian | 11, 12, 13 | apt | Yes: `<codename>-security` on security.debian.org (shown by apt as `stable-security`, `oldstable-security`); Freexian ELTS `-lts` suites. No severity. | `/var/run/reboot-required` when present, else running vs newest kernel | fixtures | 13 standard. 12 LTS (since June 2026). 11 ELTS only (Freexian, paid) since Sept 2026. |
| RHEL | 7 (ELS), 8, 9, 10 | yum (7), dnf (8+) | Yes: RHSA advisories with severity. | `needs-restarting -r`, else running vs newest kernel | fixtures | 8, 9, 10 standard/maintenance. 7 ELS add-on only. |
| Oracle Linux | 7, 8, 9, 10 | yum (7), dnf (8+) | Yes: ELSA advisories with severity. | as RHEL | fixtures | 8, 9, 10 Premier. 7 Extended Support (paid) since Jan 2025. |
| Rocky Linux | 8, 9, 10 | dnf | Yes: RLSA advisories with severity. | as RHEL | fixtures | Standard. |
| AlmaLinux | 8, 9, 10 | dnf | Yes: ALSA advisories with severity. | as RHEL | fixtures; lab VMs for 8, 9, 10 | Standard. Security support ends 8: May 2029, 9: May 2032, 10: May 2035. |
| CentOS | 7, Stream 9, Stream 10 | yum (7), dnf (Stream) | CentOS 7: **no** (mirrors publish no updateinfo). Stream: partial; Stream often has no security advisories, treat as "all updates". | as RHEL | fixtures | 7 EOL (June 2024). Stream 9 until 2027-05-31, Stream 10 until 2030-05-31. Stream 8 (ended 2024-05-31) and CentOS Linux 8 (ended 2021-12-31) get the end-of-life warning; they share os-release `ID=centos`, so only the name tells Stream from the old rebuild. |
| Amazon Linux | 2, 2023, 2027 (preview) | yum (2), dnf (2023), dnf5 (2027) | Yes: ALAS advisories with severity. | as RHEL | fixtures | 2023 standard. **2027 is in public preview** (AWS: evaluation only, not for production; supported until 2032 after general availability): it shows the "might work" warning, checked by a CI container and a lab VM, until it is generally available. **2 reached EOL on 2026-06-30.** Amazon Linux 1 (2018.03) uses yum; it is EOL, so it gets the unsupported warning. |
| Fedora | 44, 45 (the two maintained releases) | dnf (dnf5) | Yes: FEDORA advisories; severity often "None". | dnf5 `needs-restarting` (dnf5-plugins), else kernel comparison | fixtures (dnf5) | **Fedora has no LTS.** Each release gets ~13 months; only the newest two get updates (43 went EOL 2026-12-02). Older ones still map to dnf but get no fixes. |
| SLES | 12 SP5, 15 SP6/SP7, 16.0 | zypper | Yes: SUSE patches, category and severity. | `zypper needs-rebooting` (exit 102), else `/run/reboot-needed` | fixtures | 15 SP7 and 16 standard. 15 SP6 and 12 SP5 LTSS (paid). |
| SLED | 15 SPx | zypper | as SLES | as SLES | detection only | as SLES. |
| openSUSE Leap | 15.6, 16.0 | zypper | Yes: openSUSE patches. | as SLES | CI container, Hyper-V lab VM, fixtures | 16.0 standard until 2027-10-31. 15.6 EOL (2026-04-30). |
| openSUSE Tumbleweed | rolling | zypper | Partial. | as SLES | detection only | Rolling. |
| **Not supported**: SLE Micro 5.x, SL Micro 6.x, openSUSE MicroOS / Leap Micro, SLES 16 *Immutable*, Fedora CoreOS / Silverblue / Kinoite / IoT / `*-atomic` | | refused (`ErrImageBased`) | | | fixtures (refusal) | See "Image-based systems". |

Distributions not named here still work when their `ID_LIKE` names a
family we know, for example Linux Mint (`ubuntu debian`) gets apt and
MIRACLE LINUX or Scientific Linux (`rhel ...`) get dnf or yum by major
version. They are untested: treat them as best effort.

### Per-family notes

**dnf5 (Fedora 41 and later).** Fedora replaced dnf 4 with dnf5. RHEL 10,
Rocky 10, Alma 10, Oracle 10 and CentOS Stream 10 still use dnf 4. The dnf
driver runs the same commands on both: `check-update` and `updateinfo` are
kept as aliases in dnf5, `check-update` still exits 100 when updates exist,
and `needs-restarting -r` is accepted. The output shapes differ slightly
(a heading line, a header row, the advisory type in its own column), and
the parsers handle both; see the top of `internal/osdriver/rpm.go`.
`needs-restarting` needs the `dnf5-plugins` package on Fedora (dnf-plugins-core
on EL); without it we compare the running kernel with the newest installed one.

**Debian security.** Since Debian 11, security updates come from the
`<codename>-security` suite (`bookworm-security`, `trixie-security`); apt
shows its alias, such as `Debian-Security:13/stable-security`. Debian LTS
publishes into the same suite, so it needs no special handling. Freexian's
ELTS uses its own `<codename>-lts` suite, which we also treat as security.
Debian publishes no severity, so Severity is empty.

**SLES 12 vs 15/16.** zypper 1.13 on SLES 12 SP5 omits the installed
version in `list-updates` (we read it from rpm) and may lack `zypper
needs-rebooting` (we fall back to `/run/reboot-needed`). Commands and the
XML format are otherwise the same.

**RHEL-family 7.** yum, not dnf. RHEL 7 ELS and Oracle 7 Extended Support
still publish advisories; CentOS 7 never did, so on CentOS 7 every update
shows as non-security and a security-only install does nothing.

### Image-based systems

SLE Micro, SL Micro, openSUSE MicroOS, SLES 16 Immutable and Fedora's
ostree editions keep the root filesystem read-only. Updates are installed
into a new snapshot (`transactional-update` on SUSE, `rpm-ostree` / `bootc`
on Fedora) that only becomes active after a reboot. Our install flow
re-scans after installing to see what went in; on these systems nothing
changes until the reboot, so every update would look failed. They need
their own driver, so `DriverFor` refuses them with a clear error
(`ErrImageBased`) instead of running zypper or dnf. Detection uses `ID`
(`sle-micro`, `sl-micro`, `opensuse-microos`, `opensuse-leap-micro`) and
`VARIANT_ID` (`transactional`, `coreos`, `silverblue`, `kinoite`, `iot`,
`*-atomic`).

## Windows

All Windows versions use the same `windows` driver: the Windows Update
Agent API through PowerShell scripts, over WinRM, OpenSSH or RPC over SMB. The detect
step records the edition in the OS name, for example
`Windows 11 Pro 24H2 (client)`, `Windows Server 2022 Datacenter (server)`
or `Windows Server 2019 Standard (server, domain controller)`. The version
stays the kernel version (`10.0.26100`).

Server and client share build numbers (14393 is Server 2016 and
Windows 10 1607; 26100 is Server 2025 and Windows 11 24H2), so detection
reads `Win32_OperatingSystem.ProductType` (1 = workstation, 2 = domain
controller, 3 = server) before mapping the build to a name.

| OS | Build | Security metadata | Reboot detection | Tested | Support status (Dec 2026) |
|---|---|---|---|---|---|
| Windows Server 2012 R2 | 9600 | Yes: MSRC severity on WUA updates | Registry flags (CBS, WU, pending file renames) | fixtures | **EOL**: ESU year 3 ended 2026-10-13. |
| Windows Server 2016 | 14393 | Yes | as above | fixtures (detect) | Extended support until 2027-01-12. |
| Windows Server 2019 | 17763 | Yes | as above | fixtures (detect, Server Core) | Extended support until 2029-01-09. |
| Windows Server 2022 | 20348 | Yes | as above | fixtures | Mainstream until 2026-10-13, extended until 2031-10-14. |
| Windows Server 2025 | 26100 | Yes | as above | fixtures (detect) | Mainstream. |
| Windows 10 22H2 | 19045 | Yes | as above | fixtures (detect) | Ended 2025-10-14; ESU only (consumer ESU ended 2026-10-13; commercial ESU continues). |
| Windows 10 Enterprise LTSC 2019 / 2021 (and IoT) | 17763 / 19044 | Yes | as above | fixtures (detect) | LTSC 2019 until 2029-01-09; LTSC 2021 until 2027-01-12 (IoT LTSC 2021 until 2032-01-13). |
| Windows 11 23H2, 24H2, 25H2 | 22631, 26100, 26200 | Yes | as above | fixtures (detect) | Each feature update: 24 months (Home/Pro) or 36 months (Enterprise/Education). 25H2 current; 24H2 Enterprise only; 23H2 ended Nov 2026. |
| Windows 11 Enterprise / IoT Enterprise LTSC 2024 | 26100 | Yes | as above | fixtures (detect) | LTSC 2024 until 2029-10-09; IoT LTSC 2024 until 2034-10-10. |

### Windows client caveats

Clients work, but they are not set up for remote management out of the box:

- **Remoting is off by default.** Windows 10/11 ship with WinRM disabled
  and no OpenSSH server. Enable one: `Enable-PSRemoting` (needs a Private or
  Domain network profile, or `-SkipNetworkProfileCheck`), or
  `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0` and start
  `sshd`. Group Policy can do either for a fleet. RPC over SMB needs only
  a firewall rule for TCP 445 ([client guide](clients/windows-client.md#option-c-rpc-over-smb-tcp-445)).
- **Local accounts and UAC.** Remote logons with a *local* administrator
  account get a filtered, non-admin token unless
  `LocalAccountTokenFilterPolicy` is set. Domain admin accounts are not
  affected.
- **Windows Update for Business deferrals.** If a device has quality-update
  deferrals, a target release version, or is managed by Intune / Autopatch,
  Windows Update hides updates until the deferral passes. Patchwright only
  sees what the Windows Update Agent offers, so a "missing" update is often
  a policy, not a bug. We never change those policies (see
  `docs/decisions.md`).
- **Feature updates** (for example 24H2 to 25H2) are not offered as normal
  updates and are out of scope.
- **Laptops sleep.** A sleeping or off-network client fails the job; retry
  later.
- **Home edition** has no Group Policy and limited update control; it works
  but is not a recommended target.

## Adding a platform

1. Capture `/etc/os-release` (or detect output on Windows) and add it to
   `internal/osdriver/testdata`.
2. Add a row to `TestParseOSReleaseFixtures` (or `TestParseWindowsOS`).
3. If the package manager's output differs, capture it and add parser
   fixtures and tests next to the existing ones.
4. Update this page.
