# Hyper-V lab: validate Patchwright end to end

This lab lets anyone check that Patchwright works, on real Linux and Windows
VMs in a controlled environment on one Windows machine. A build script creates
the VMs and an Active Directory domain. A test suite then drives Patchwright
against them with every transport: SSH, WinRM (NTLM, Kerberos, HTTPS), RPC
over SMB and the agent. It covers patching, reboots, snapshots and deployments.

The scripts are in [`test/lab/hyperv`](../../test/lab/hyperv). Run them from
that folder in Windows PowerShell.

## Requirements

The lab runs only on a Windows computer with Hyper-V, and it needs **WSL 2**:
the Linux disk images are prepared inside WSL.

| Requirement | Used for | Who installs it |
|---|---|---|
| Windows 10 or 11 Pro, Enterprise or Education | Hyper-V runs the VMs | you |
| An administrator account | Hyper-V, the lab network, the elevated task | you |
| Hyper-V turned on | the VMs | `Install-LabPrerequisites.ps1` |
| 16 GB RAM or more, about 150 GB free disk | VMs and disk images | you |
| Internet access | cloud images, Windows ISOs, packages | you |
| OpenSSH Client (`ssh`, `ssh-keygen`) | reaching the Linux VMs | `Install-LabPrerequisites.ps1` |
| Docker Desktop | runs the Patchwright being tested | you |
| WSL 2 with a Linux distribution | preparing the Linux disk images | `Install-LabPrerequisites.ps1` |
| In that distribution: `qemu-utils`, `cloud-image-utils`, `lvm2`, `openssl`, `curl` | converting images, cloud-init disks, adding the Oracle Linux 8 drivers | `Install-LabPrerequisites.ps1` |

### Prepare the computer

Run this once, before the build and the tests, from `test\lab\hyperv`, in a
normal PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-LabPrerequisites.ps1
```

It turns on WSL, Hyper-V and the OpenSSH Client if they are missing, with one
administrator (UAC) prompt; if it asks for a restart, restart and run it
again. It then adds a separate distribution named `patchwright-lab` (Ubuntu 24.04) with the packages
above, and says which other requirements are still missing. Your own WSL
distributions stay as they are. The distribution has no user account and runs
as root, so no `sudo` password is asked. The build uses it automatically; without it, the build uses your
default distribution, or the one given with `-WslDistro`. To remove it:
`wsl --unregister patchwright-lab`.

The build downloads the Windows evaluation ISOs (about 8 GB each) into
`D:\ISOs`, or into the folder given with `-IsoDir`.

## Build the lab

Run this in an elevated PowerShell window:

```powershell
.\New-PatchwrightLab.ps1
```

It creates these VMs on a private network, 192.168.250.0/24 (this machine is
192.168.250.1):

| VM | Address | Role |
|---|---|---|
| pw-ubuntu | .11 | Ubuntu 24.04 |
| pw-rocky | .12 | Rocky Linux 9 |
| pw-dc | .20 | Windows Server 2025, domain controller of `pwlab.test` |
| pw-win2025 | .21 | Windows Server 2025, domain member |
| pw-win11 | .22 | Windows 11 Enterprise, workgroup |

Optional VMs, added with `-VM`:

| VM | Address | Role |
|---|---|---|
| pw-hv (`hv`) | .30 | nested Hyper-V host, for the Hyper-V snapshot tests |
| pw-kvmhost (`kvmhost`) | .70 | Ubuntu 24.04 with Docker and nested KVM, runs the Linux half of the suite (see below) |
| pw-win2022 (`win2022`) | .23 | Windows Server 2022, workgroup |
| pw-win2019 (`win2019`) | .24 | Windows Server 2019, workgroup |
| pw-win2012r2 (`win2012r2`) | .25 | Windows Server 2012 R2, workgroup, WinRM and RPC only |

More Linux distributions, one VM each, are also available with `-VM`: Debian, Ubuntu 22.04, AlmaLinux 8, 9 and 10, Rocky Linux 8, CentOS 7 and Stream 9 and 10, Fedora, openSUSE Leap 15.6 (end of life, for the warning) and 16.0, Oracle Linux 8 to 10, Amazon Linux (2, 2023 and the 2027 preview; download the 2027 KVM image yourself from the AL2027 guide, `linux-image.sh` looks for `al2027*-kvm-*.qcow2`) and RHEL (RHEL images need a Red Hat sign-in, so download them yourself).

Oracle Linux 8's cloud image has no Hyper-V disk or network driver. While preparing it, the build adds Oracle's `kernel-uek-modules` package to the image as the WSL root user, which needs no password. It also repairs the image's `cloud-init` (23.4-7.0.4 calls a function it does not have, so network setup fails).

For example, the full lab: `.\New-PatchwrightLab.ps1 -VM ubuntu,rocky,dc,winserver,win11,hv`.

### The Linux half under KVM

The suite also runs without Hyper-V guests, in a KVM lab inside Docker
(`test\lab\kvm`): a libvirt host container builds `pw-ubuntu` and `pw-rocky` as
KVM VMs, with Postgres and Patchwright next to them. Checks for a VM that is
not in the lab are skipped, and so are those that need Hyper-V itself
(`hyperv-snapshots`, `hypervisor-kit`, the nested `hv` guest), Keycloak, the
browser screenshots and the enterprise scenario. Two ways to run it, both on
the Windows machine:

- With Docker Desktop (needs `/dev/kvm`, which its WSL 2 backend provides):
  `.\test\lab\kvm\run-lab.ps1`. `-Stage health,ssh-linux` picks stages.
- On the Ubuntu VM `pw-kvmhost`, which has Docker and nested KVM:
  `.\Invoke-LabElevated.ps1 build kvmhost` once (about ten minutes), then
  `.\test\lab\kvm\Invoke-KvmHostRun.ps1`. It copies the committed files of the
  checkout to the VM, so what runs is what is committed. `test -Stage ...`
  and `down` work as in `run-lab.ps1`. The VM is not in the import list and
  has no `lab-baseline` checkpoint. `test -WindowsUpdates` installs real
  Windows updates, as `-IncludeWindowsUpdates` does for the Hyper-V suite.

**Windows guests under KVM.** The Windows VMs (`dc`, `winserver`, `win11`,
`win2022`, `win2019`, `dc2`, `wsus`) are built from the same base disks as the
Hyper-V lab. Copy the disk of each edition you want to `~/images` on
`pw-kvmhost` first, for example
`scp C:\PatchwrightLab\images\server2025-core.vhdx labadmin@192.168.250.70:images/`
(`server2022-core`, `server2019-core` and `win11-enterprise` the same way), then
run `Invoke-KvmHostRun.ps1 build -VM winserver,dc,...`. The first build converts
each disk to qcow2 once; every VM is an overlay of it. The domain `pwlab.test`
is made on `pw-dc` as in the Hyper-V lab. The guests' answer file, clock zone
and DNS are set by the lab, and commands reach a guest over SSH with the lab
password (a key login would not carry network credentials, which Active
Directory commands need). Windows 11 gets a virtual TPM (swtpm).
`pw-win2012r2` and the nested `hv` guest are not built under KVM.

A build takes about an hour, mostly downloads. When it finishes, each VM has a
`lab-baseline` checkpoint, and the lab password and SSH key are in
`C:\PatchwrightLab`.

**The elevated task.** The build registers an on-demand scheduled task,
`PatchwrightLab-Elevated`. With it, the suite and `Invoke-LabElevated.ps1` can
reset VMs without a UAC prompt. The task runs this checkout's lab scripts as
administrator. Anyone who can edit them or write
`C:\PatchwrightLab\unattended\request.txt` can therefore act as administrator
without a prompt. Use it on a personal lab machine only. Skip it with
`-NoElevatedRunner`, or remove it with `.\Register-LabRunner.ps1 -Unregister`.

## Run everything with one command

```powershell
powershell -ExecutionPolicy Bypass -File .\Start-LabTestSuite.ps1
```

This builds Patchwright from this checkout, starts it and runs the whole suite
without asking anything else. It uses no AI and no CI service: every check
compares what Patchwright did with a fixed expected result.

If the window does not run as administrator, Windows shows one UAC prompt.
Confirm it; the suite continues in a new window. Docker Desktop is started if it
is not running, and the computer stays awake until the suite ends. Keep a laptop
plugged in with its lid open.

| Option | Effect |
|---|---|
| `-Stage health,setup,import,rpc` | runs only these stages |
| `-Build` | first builds the lab VMs that are missing |
| `-SkipStack` | tests the lab Patchwright that is already running |
| `-IncludeWindowsUpdates` | also installs Windows updates (30 to 90 minutes per VM) |
| `-NoScreenshots` | skips the web UI screenshots |
| `-CheckOnly` | only says whether the suite could run |

| Exit code | Meaning |
|---|---|
| 0 | no check failed |
| 1 | at least one check failed |
| 2 | the suite could not run, for example because the UAC prompt was declined or another lab run is in progress |

The log is `C:\PatchwrightLab\unattended\<time>-test.log`. The sections below
describe each step on its own.

## Start Patchwright for the lab

```powershell
.\Start-LabStack.ps1
```

This runs Patchwright from this checkout as a separate Docker Compose project,
`patchwright-lab`, at https://localhost:18444. It does not touch any other
Patchwright deployment on the machine.

To look at the lab instance yourself, open https://localhost:18444 (the browser warns about the lab's self-signed certificate) and sign in
as **admin**. The password is in
`deploy\secrets\patchwright_admin_password`; this copies it to the clipboard:

```powershell
Get-Content ..\..\..\deploy\secrets\patchwright_admin_password | Set-Clipboard
```

![The lab Patchwright sign-in page](../images/hyperv-lab/lab-sign-in.png)

After a test run it shows the lab servers, the `lab-*` credentials and the
`hyperv-lab` group. While a run is in progress, leave those alone: the tests
use them, and each run removes its own leftovers when it starts.

## Run the suite

Run the whole suite:

```powershell
.\Invoke-LabTests.ps1
```

Run selected stages:

```powershell
.\Invoke-LabTests.ps1 -Stage health,setup,import,rpc
```

The stages are `health`, `setup`, `import`, `ssh-linux`, `ssh-windows`,
`winrm-ntlm`, `winrm-kerberos`, `winrm-https`, `rpc`, `agent`, `agent-removal`,
`gmsa`, `windows-update-source`, `older-windows`, `ha-groups`,
`win-install-progress`, `patching`, `os-snapshots`,
`hyperv-snapshots`, `hypervisor-kit`, `host-checks`, `deployments`, `artifacts`, `apps`, `rbac`, `ad-import`,
`linux-distros`, `release-lock`, `catch-up`, `baselines`, `reboot-callback`,
`agent-update`, `script-settings`, `group-admin`, `password-logout`,
`reports` and `audit`. Most stages need `health`, `setup` and `import` first.
The comment at the top of `Invoke-LabTests.ps1` lists what each stage checks.

`hyperv-snapshots` runs the
[hypervisor test kit](../../test/kit/hypervisors/README.md) against the nested
host pw-hv with settings the stage makes itself, including a revert that is
checked on the VM's disk, then tests the Hyper-V import source.
`hypervisor-kit` runs the same kit against your own hypervisors and clouds:
put `vmware.txt`, `nutanix.txt`, `aws.txt` and so on (templates in
`test\kit\hypervisors\templates\`) in `C:\PatchwrightLab\hypervisors\`.
Without any file the stage is skipped.

`host-checks` runs Patchwright's built-in capture and validation scripts and the
lab's own scripts in `test\lab\hyperv\host-checks\` against the same reboots of
pw-ubuntu, pw-rocky, pw-win11 and pw-win2025. After a clean reboot every
script must pass. After a reboot that loses a service (cron on Linux, Spooler on
Windows), every script must fail and name that service.

`agent-update` tests the [one-click agent update](../agent.md#updating-agents)
on pw-ubuntu and pw-rocky (systemd) and pw-win2025 (Windows service). It builds
three more agents from a copy of your checkout with a `golang:1.24` container;
the checkout is mounted read-only and the product has no test hooks:

| Version | Build | Expected |
|---|---|---|
| `v99.0.1` | unchanged | updated: new process, new binary, old one kept as `.old` |
| `v99.0.2` | `run` never dials the gateway | rolled back after the 5 minute confirmation timeout |
| `v99.0.3` | `run` exits at once | rolled back (at once on Windows, after the timeout under systemd) |

The new binary performs the swap (`apply-update`), which none of the edits
touch. The stage also checks that a push is refused for a wrong `.sha256` and
for a binary that is not the announced version. Every result is checked in the
API and on the host.

Each build is copied into `/opt/patchwright/agents` of the lab's own
patchwright container. The originals are saved in
`C:\PatchwrightLab\agent-update\original` and put back when the stage ends. If
a run is killed, the next run of the stage puts them back first; recreating the
container does too. Until then, every agent install from the lab gets a test
build, so this stage runs alone. It takes about 20 minutes plus the VM reset
(an estimate).

`script-settings` tests [script settings](../builtin-scripts.md), **Test on
host** and **Pick from host** through the API on pw-win2025 (WinRM, and a
subset over SSH) and pw-ubuntu (SSH). It needs `setup` and `import` first.

- Every setting type (services, ports, number, text, bool) must arrive in the
  script exactly: quotes (also the typographic ones PowerShell reads as
  quotes), `$`, backticks, shell characters, unicode, empty values, lists and
  a 2048 byte text. The script prints what it got as base64.
- Hostile values try to create a file in a canary directory on the host, which
  is then checked without Patchwright. A control script first shows that the
  account can write there.
- Newlines and other values that do not fit their type must be refused.
- Values saved on the server win over the form's; drain and resume scripts are
  not run.
- Pick from host must list what the host runs, and the picked services and
  ports must pass the built-in check.
- The lab and admin passwords must be in no output, audit entry, credential
  list or server log. There is no secret setting type: setting values are
  shown in job output and the audit log.

Not covered: settings saved on a group or a plan taking effect in a deployment,
and the agent and RPC transports.

`group-admin` and `password-logout` check two fixes from the
[security review](../security-review.md), through the API and in a real browser
session (headless Microsoft Edge, on debugging ports 9335 and 9334; the
screenshots use 9333). Both need the Patchwright under test to include those
fixes: rebuild it with `Start-LabStack.ps1` first.

- `group-admin` makes a group, its admin and a server record of its own that
  points at pw-ubuntu. The group admin must get 403 editing the address, port,
  transports, credential or TLS checking, and deploying an agent from a download
  URL of their own, and must still be able to rename, tag, scan and pin the host
  key. It needs `setup` first.
- `password-logout` changes the password of a throw-away user. Its API sessions,
  browser session and command-line login must end, while an API key and the
  administrator's session keep working.

Options:

- `-IncludeWindowsUpdates` also installs Windows updates (30 to 90 minutes per VM).
- `-NoReset` keeps the VMs as they are between stages.
- `-NoScreenshots` skips the web UI screenshots.

## Run unattended and watch progress

To run several steps one after another without staying at the computer, put
one step per line in `C:\PatchwrightLab\queue.txt` (a `build ...` or `test ...`
action, `download <file> <url>`, or `wait-file <path>`), then start the queue
task:

```powershell
schtasks /run /tn PatchwrightLab-Queue
```

A status window opens and redraws every few seconds. It shows each step as
`[x]` done, `[~]` running, `[ ]` waiting or `[!]` failed, with the milestones
the running step has reached (VMs created, first-boot setup finished, each test
stage with its pass/fail/skip counts).

![Lab status window during a build](../images/hyperv-lab/status-window.png)

Closing the window stops nothing. Only one status window opens at a time. To open it again, or to see more detail (`-Replace` closes the open one):

```powershell
.\Show-LabStatus.ps1 -Verbosity 2 -Replace
```

`-Verbosity 0` shows only the steps and failures; `1` (the default) adds the
running step's milestones; `2` adds every check and the latest log lines.
Run `Start-LabQueue.ps1` yourself with `-NoWindow` to run a queue without the window.

## Read the results

Each check prints one line: PASS, FAIL or SKIP, with a short detail. The run
ends with a summary per stage. It also writes:

- `C:\PatchwrightLab\test-results\<time>.json`, with every check and its detail;
- `C:\PatchwrightLab\screenshots\<time>\`, with screenshots of the web UI.

A SKIP explains itself: for example, a VM that is not built, or a feature that
this Patchwright build does not have.

## Reset and tear down

Put VMs back to `lab-baseline`, which takes seconds:

```powershell
.\Reset-PatchwrightLab.ps1                  # all lab VMs
.\Reset-PatchwrightLab.ps1 -Name pw-win2025
```

Delete VMs:

```powershell
.\Remove-PatchwrightLab.ps1 -Name pw-rocky  # one VM
.\Remove-PatchwrightLab.ps1 -All            # VMs, network, elevated task
```

Stop the lab's Patchwright with `docker compose -p patchwright-lab down`.

## Single sign-on against Keycloak

`test/sso/keycloak/run.ps1` needs only Docker, not the lab. It starts Patchwright
from this checkout next to a throwaway Keycloak, checks each role, a
group-limited operator, an unmapped user, a wrong password, a forged callback and
the removal of a role, then removes everything.
