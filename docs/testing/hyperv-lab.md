# Hyper-V lab: end-to-end tests on a Windows laptop

The unit tests and the Docker end-to-end test (`test/e2e`) run in CI, but
containers cannot reboot, have no Windows, no Active Directory and no
hypervisor. This lab fills that gap: real VMs on a Windows 10/11 laptop's
Hyper-V, and a test suite (`test/lab/hyperv/Invoke-LabTests.ps1`) that
proves Patchwright does what these docs say, against every transport.

Quick reference (files, commands): [test/lab/hyperv/README.md](../../test/lab/hyperv/README.md).

## What you need

- Windows 10/11 Pro, Enterprise or Education (Hyper-V), 16 GB RAM or more
  (the default lab starts with 6 GB, grows to 11 GB), ~100 GB disk.
- WSL with an Ubuntu distro, and in it `qemu-utils` and `cloud-image-utils`
  (`wsl -- sh -c "sudo apt-get update && sudo apt-get install -y qemu-utils cloud-image-utils"`; for a distro other than the default, use `wsl -d <name> -- ...` and pass `-WslDistro <name>` to the build script).
- Docker Desktop ([Windows host guide](../deployment/windows-docker.md)).
- The Windows Server 2025 evaluation ISO (the script downloads it, 8 GB).

## How the lab is built

**Network.** Hyper-V's *Default Switch* hands out a new subnet after every
reboot, so VM addresses would keep changing. The script makes an
*Internal* switch (a virtual network only the laptop and the VMs are on),
gives the laptop `192.168.250.1` on it, and adds a Windows NAT
(`New-NetNat`) so the VMs reach the internet through the laptop, the same
way a home router works. Each VM gets a fixed MAC address and its static IP
is tied to that MAC, so nothing depends on interface names. The firewall
lets the lab subnet reach the laptop on TCP 18443 (agent gateway) and 18080
(agent download).

**Linux VMs: cloud images + cloud-init.** Distros publish "cloud images"
(a disk with the OS already installed) that configure themselves on first
boot from a small *seed* disk, using `cloud-init`. WSL downloads the image,
checks its SHA-256, converts it from QEMU's `qcow2` to Hyper-V's `VHDX`
(`qemu-img`), and builds the seed ISO (`cloud-localds`) with `user-data`
(users, keys, sudo rule, packages), `meta-data` (the VM's name) and
`network-config` (the static IP).

**Windows VMs: apply the image, skip the installer.** A Windows ISO
contains `sources\install.wim`, an archive of the installed OS per edition.
The script partitions a VHDX like a real UEFI disk, unpacks the edition
onto it (`Expand-WindowsImage`) and makes it bootable (`bcdboot`), once per
edition. Each VM gets a copy plus its own *answer file*
(`Windows\Panther\unattend.xml`: name, IP, passwords) and
`SetupComplete.cmd`, which runs `guest\windows-setup.ps1` as SYSTEM after
setup: WinRM over HTTPS, OpenSSH with the lab key, firewall rules, as in
[the Windows Server client guide](../clients/windows-server.md).

**Active Directory.** `pw-dc` is promoted to the domain controller of a new
forest `pwlab.test` (`.test` is reserved for testing, so it never clashes
with a real domain). The script creates `svc-patchwright` (the Kerberos
account Patchwright uses), the group *Patchwright Server Admins* (local
admins on the members, and in the domain's built-in Administrators so the
DC itself can be patched), `svc-ldap-read` for the AD import, and gives
the DC a self-signed certificate so LDAPS works. `pw-win2025` joins the
domain. All of this goes through **PowerShell Direct**
(`Invoke-Command -VMName`), which talks to a VM over Hyper-V's VMBus and
needs no network at all.

**Nested Hyper-V (optional).** Patchwright must never manage the laptop, so
the Hyper-V snapshot provider is tested against `pw-hv`, a VM with the
Hyper-V role (nested virtualization: static memory, virtualization
extensions exposed, MAC spoofing on). It holds `pw-nested`, a tiny VM
without an OS: a checkpoint does not care what is inside. Its *Notes* field
is saved in every checkpoint, which is how the test proves a revert
happened.

**Older Windows Server (optional).** `-VM win2022,win2019,win2012r2` adds
`pw-win2022` (.23), `pw-win2019` (.24) and `pw-win2012r2` (.25), workgroup
machines built from the official Evaluation Center ISOs the same way. Server
2012 R2 is the oldest platform Patchwright supports. It has Windows PowerShell
4.0, so the guest setup uses `net user` and the old `New-SelfSignedCertificate`.
It has no OpenSSH, so it is managed over WinRM and RPC only. It has no
PowerShell Direct either, so the lab reaches it over WinRM HTTPS. The
`older-windows` stage runs scans (WinRM, SSH, RPC), an install, a reboot, and
the agent with remote removal against each of them. On 2012 R2 it expects the
agent deploy to be refused, because Go binaries no longer run there.

On Rocky, `cloud-init` writes the NetworkManager profile itself in `bootcmd`.
That happens before any package step, because the profile rendered from
`network-config` never came up on Hyper-V.

**Baselines.** When a VM's setup (and domain join) is finished, the script
takes a Production checkpoint `lab-baseline`. `Reset-PatchwrightLab.ps1`
restores it in seconds, so each transport is tested on a clean VM without
rebuilding. Patchwright's own snapshots have other names and the suite
never deletes `lab-baseline`.

## Running elevated without a UAC prompt (and what that costs)

Building VMs, resetting them to `lab-baseline` and PowerShell Direct all
need administrator rights. So that a long run (overnight, or a test suite
that resets VMs between stages) does not stop at a UAC prompt,
`New-PatchwrightLab.ps1` registers an **on-demand scheduled task**,
`PatchwrightLab-Elevated`, during its own (elevated) run:

- It has **no trigger**. It runs only when started with
  `schtasks /run /tn PatchwrightLab-Elevated`, as you, with your highest
  rights, and only while you are signed in.
- It runs `Start-LabUnattended.ps1 -Once` **from the checkout it was
  registered from**, which reads `C:\PatchwrightLab\unattended\request.txt`
  and accepts only `build`, `test`, `reset` and `remove` of lab VMs / test
  stages (names limited to `[a-z0-9-]`), each mapped to one of the lab
  scripts in that folder. Each run is logged to
  `C:\PatchwrightLab\unattended\<time>-<action>.log`, and `status.txt`
  records its start and exit code.
- `Invoke-LabElevated.ps1 reset pw-ubuntu` writes the request, starts the
  task, streams the log and returns the exit code. `Invoke-LabTests.ps1`
  uses it for VM resets when it is not itself elevated.

**The trade-off.** The task runs the repository's lab scripts as
administrator. Anyone who can edit those scripts in the checkout, or write
the request file, can therefore get administrator rights through it
without a prompt: that is you, and any tool running as you (including an
AI assistant working in the checkout). It is a convenience for a personal
lab machine, not something to leave on a shared or production one.

- Skip it: `New-PatchwrightLab.ps1 -NoElevatedRunner`.
- Remove it when you are not testing: `.\Register-LabRunner.ps1 -Unregister`
  (elevated). `Remove-PatchwrightLab.ps1 -All` removes it too.
- Check it is there: `Get-ScheduledTask PatchwrightLab-Elevated`.

`Start-LabUnattended.ps1` can also be started by hand in an elevated window
for an unattended run: it waits for ISO downloads to finish, builds,
optionally runs the suite (`-RunTests`), then serves requests for `-Hours`.

## Screenshots

The suite saves screenshots of the web UI to `C:\PatchwrightLab\screenshots\<time>\` (`-NoScreenshots` turns them off): the reboot-dependency graph with the lab's dependencies (servers, a selected server, groups), a server's updates, a deployment while it runs and once it has finished, the deployment that failed validation and reverted, and the main pages at the end. `Capture-LabScreenshots.ps1` needs neither Node nor Playwright: it starts the Microsoft Edge that comes with Windows headless, hands it the session cookie from an API login, and saves each page through Edge's DevTools protocol at 1600x1000, 2x. It works against any Patchwright:

```powershell
.\Capture-LabScreenshots.ps1 -BaseUrl http://localhost:18080 -OutDir C:\temp\pw-shots
```

## How Patchwright is run for the lab

`Start-LabStack.ps1` starts the normal stack (`deploy/compose.yaml`) with
an overlay, `compose.lab.yaml`, as its own Compose project
`patchwright-lab` (its own database, so a real deployment's data is never
touched). The overlay:

- sets `PATCHWRIGHT_PUBLIC_URL=http://192.168.250.1:18080` and
  `PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=192.168.250.1:18443`, so agents in the
  VMs download the binary from and dial back to the laptop;
- mounts `krb5.conf` (realm `PWLAB.TEST`, KDC `192.168.250.20`) and pins
  the lab's DNS names with `extra_hosts`, because the container's DNS
  (Docker Desktop's) does not know `pwlab.test`
  ([Kerberos](../deployment/kerberos.md) explains why Kerberos needs both).

Docker Desktop sends the container's outbound traffic from Windows itself,
so the container reaches `192.168.250.x` directly.

## What the suite checks

Each stage prints one line per check (PASS, FAIL or SKIP) and the run ends
with a summary and `C:\PatchwrightLab\test-results\<time>.json`.

| Stage | Proves |
|---|---|
| `health`, `setup` | the API answers, admin logs in; credentials of every kind can be created, a Kerberos user without `@domain` is refused |
| `import` | CSV import preview + apply creates the servers and groups; applying twice changes nothing |
| `ssh-linux` | SSH with a key and `sudo -n sh` on Ubuntu (apt) and Rocky (dnf); the host key is pinned |
| `ssh-windows` | SSH to Windows (OpenSSH, key in `administrators_authorized_keys`) |
| `winrm-ntlm` | WinRM HTTPS with a local account |
| `winrm-kerberos` | WinRM with a domain account to a member and to the DC; Kerberos to an IP fails with a hint |
| `winrm-https` | the [WinRM HTTPS tool](../clients/winrm-https.md) ([decision 41](../decisions.md)): on a VM with only an HTTP listener, check (not ready), preview, apply, check (listener, TLS probe, HTTPS login, ready), switch the server to HTTPS and scan; the downloadable `winrm-https.ps1` run by hand on a second VM; a GPO that sets *Allow Basic authentication* on pw-win2025 is reported as Group Policy and left alone by Configure |
| `rpc` | the [RPC over SMB transport](../clients/windows-server.md#agentless-alternative-rpc-over-smb-tcp-445) ([decision 38](../decisions.md)) with **WinRM stopped and disabled**: scans with a local account (NTLM), a domain account (NTLM) and Kerberos (`cifs/<fqdn>`), fallback from `winrm` to `rpc`, a script run as SYSTEM, a cancelled job leaves no process or `patchwright-rpc-*` file, agent deploy over rpc, no `PatchwrightRPC-*` service left; reports the System log events (7045/7000/7009, 1053) and any Defender detections |
| `agent` | the agent with **local accounts only**: pw-win11 (a workgroup machine, never joined) deployed over WinRM, SSH and RPC with `.\pwremote`, pw-win2025 (a domain member) with `.\pwremote` too, and both Linux VMs; install creates its own service account (`patchwright-svc` / `patchwright`); scan, install and reboot through the agent alone; remote removal, then a direct look at the VM (ssh.exe, PowerShell Direct) that nothing is left |
| `agent-removal` | remote removal in every mode on every OS: graceful (config kept, account deleted), purge with `keep_account`, the agent stopped first so the server falls back to SSH/WinRM/RPC, and `force` (host untouched, agent revoked) followed by `patchwright-agent uninstall --purge` by hand. After each: service, binary, sudoers/shims or logon rights, account, config, process and gateway connection checked on the VM directly, and the API shows the agent removed with no agent transport |
| `gmsa` | [Patchwright-managed gMSA](../gmsa.md): profile, `check`, `provision` (gMSA and hosts group appear in AD), a DC refused as host, agent deployed on pw-win2025 with `gmsa_id` (host added to the group, `Test-ADServiceAccount` True, service runs as `PWLAB\pwlabagent$`, no local account), scan and install through it, removal (host out of the group, gMSA kept), `teardown` (gMSA and group gone), audit entries |
| `windows-update-source` | [Windows update source](../windows-update-source.md), skipped until the server has it: each value (`device`, `windows_update`, `microsoft_update`, `inherit`) scanned and named in the job log; precedence (server wins, agreeing groups apply, disagreeing groups fall back to `device`); the first `microsoft_update` scan registers Microsoft Update without changing the Automatic Updates default; a WSUS policy pointing to a dead server (`device` fails or finds nothing, the bypass still works), then *Do not connect to any Windows Update Internet locations* (warning on the card, bypass scan fails); catalog import of MSRT (KB890830) and a `.msu` deployed as artifacts; the scan over SSH, WinRM NTLM and Kerberos, RPC and the agent |
| `older-windows` | only for VMs that are built: Server 2022, 2019 and 2012 R2 scanned over WinRM, SSH (not on 2012 R2) and RPC, an artifact installed, a reboot, the agent deployed, scanned and removed remotely, with nothing left on the VM; on 2012 R2 the agent deploy must be refused and leave nothing behind |
| `patching` | security updates install, a reboot changes the boot id, update history records it, a second mutating job gets 409 |
| `os-snapshots` | the `os` provider's capabilities; on Rocky a snapshot, a package installed afterwards, a revert that removes it |
| `hyperv-snapshots` | `hyperv` provider with `host_server_id`, Test, hyperv import with snapshot targets, checkpoint, revert (proved by the VM's Notes), delete |
| `deployments` | versioned validation scripts, reboot dependencies (and cycle refusal), a plan that succeeds in two reboot waves, a plan whose validation fails and reverts, schedules |
| `artifacts` | upload and deploy a `.sh` and a `.ps1`, duplicate version refused, OS mismatch refused |
| `apps` | third-party app check |
| `rbac` | a group-scoped viewer sees only its servers (404 outside, 403 on scan); a group-scoped operator can scan its own only; the CSRF header is required |
| `ad-import` | AD import over LDAPS finds the domain computers |
| `reports`, `audit` | every report in JSON and CSV, compliance summary, audit log and user activity |

Windows Update installs take 30-90 minutes, so they only run with
`-IncludeWindowsUpdates`.

## Testing one transport at a time

The VMs are cheap to reset, so it is normal to run one stage again and
again while working on one feature:

```powershell
.\Reset-PatchwrightLab.ps1 -Name pw-win2025
.\Invoke-LabTests.ps1 -Stage health,winrm-kerberos
```

`PatchwrightLab.psm1` has the same commands for poking around by hand:

```powershell
Import-Module .\PatchwrightLab.psm1
Connect-Patchwright -PasswordFile ..\..\..\deploy\secrets\patchwright_admin_password
$s = Get-PwServer -Name pw-rocky
Start-PwScan $s.id | Wait-PwJob
Install-PwAgent $s.id -GatewayUrl 192.168.250.1:18443 -DownloadUrl http://192.168.250.1:18080 | Wait-PwJob
```
