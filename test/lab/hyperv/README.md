# Patchwright Hyper-V lab and end-to-end tests

A handful of small VMs on a Windows 11 laptop's Hyper-V, and a PowerShell
test suite that drives a real Patchwright through **every** way it can
manage a machine: SSH, WinRM with NTLM, WinRM with Kerberos against a real
Active Directory, and the agent, plus patching, reboots, snapshots and
reverts, deployments, artifacts, imports, RBAC and reports.

The laptop itself is never managed by Patchwright. Hyper-V snapshots are
tested against a Hyper-V host *inside* a VM (pw-hv, opt-in).

The walkthrough with explanations is in
[docs/testing/hyperv-lab.md](../../../docs/testing/hyperv-lab.md). This
page is the quick reference.

| File | What it does |
|---|---|
| `New-PatchwrightLab.ps1` | builds the network, keys and VMs (elevated) |
| `Reset-PatchwrightLab.ps1` | puts VMs back to their `lab-baseline` checkpoint in seconds |
| `Remove-PatchwrightLab.ps1` | deletes VMs (`-All`: also the network) |
| `Start-LabTestSuite.ps1` | the whole suite unattended from one command; asks for UAC if needed |
| `Start-LabStack.ps1` | runs Patchwright in Docker Desktop, wired to the lab |
| `Invoke-LabTests.ps1` | the end-to-end suite |
| `PatchwrightLab.psm1` | PowerShell commands for Patchwright's API (used by the suite, handy by hand) |
| `compose.lab.yaml`, `krb5.conf` | the lab overlay for `deploy/compose.yaml` |
| `Install-LabPrerequisites.ps1` | run once first: Windows features, the lab's WSL distribution and packages, a requirements check |
| `linux-image.sh` | runs in WSL: cloud image -> VHDX, cloud-init seed ISO |
| `guest/` | first-boot script for the Windows VMs |

## The VMs

| VM | OS | IP | RAM | Reach it with |
|---|---|---|---|---|
| pw-ubuntu | Ubuntu 24.04 LTS | 192.168.250.11 | 2 GB | SSH |
| pw-rocky | Rocky Linux 9 | 192.168.250.12 | 2 GB | SSH |
| pw-dc | Windows Server 2025 Core, domain controller of `pwlab.test` | 192.168.250.20 | 2-3 GB | WinRM (Kerberos) |
| pw-win2025 | Windows Server 2025 Core, member of `pwlab.test` | 192.168.250.21 | 2-4 GB | WinRM (NTLM or Kerberos), SSH |
| pw-win11 (`-VM ...,win11`) | Windows 11 Enterprise | 192.168.250.22 | 4 GB | WinRM, SSH |
| pw-hv (`-VM ...,hv`) | Server 2025 Core with Hyper-V, holds `pw-nested` | 192.168.250.30 | 3 GB static | WinRM |

Downloads go to `D:\ISOs`; everything else to `C:\PatchwrightLab`.

## Requirements

Windows Pro, Enterprise or Education with Hyper-V, WSL 2, Docker Desktop, the OpenSSH Client, 16 GB RAM and about 150 GB of disk. The full list is in [docs/testing/hyperv-lab.md](../../../docs/testing/hyperv-lab.md#requirements).

## Run it

```powershell
# once: Windows features, WSL 2, the lab's own distribution and its packages, then a requirements check
powershell -ExecutionPolicy Bypass -File .\Install-LabPrerequisites.ps1

# elevated Windows PowerShell, from this folder:
powershell -ExecutionPolicy Bypass -File .\New-PatchwrightLab.ps1                 # ubuntu, rocky, dc, winserver
powershell -ExecutionPolicy Bypass -File .\New-PatchwrightLab.ps1 -VM ubuntu,rocky,dc,winserver,hv

# normal PowerShell, from this folder:
.\Start-LabStack.ps1
.\Invoke-LabTests.ps1                         # elevated, so VMs can be reset between stages
.\Invoke-LabTests.ps1 -Stage health,agent     # just some stages
```

If Hyper-V was off, `New-PatchwrightLab.ps1` turns it on and asks for a
reboot (exit code 3010); run it again afterwards. It skips what exists.
`-AddMeToHyperVAdministrators` puts you in the local *Hyper-V
Administrators* group, so resets and the suite work without elevation
(after you sign out and in).

To have the suite also snapshot a disposable VM on your own hypervisor or
cloud, put a settings file per provider in `C:\PatchwrightLab\hypervisors\`
(stage `hypervisor-kit`; see the
[test kit](../../kit/hypervisors/README.md)). Without one it is skipped.

## Accounts

The lab password is random, in `C:\PatchwrightLab\keys\lab-password.txt`;
the SSH key is `C:\PatchwrightLab\keys\patchwright_lab_ed25519`.

| Account | Where | Used for |
|---|---|---|
| `pwremote` | Linux VMs | Patchwright over SSH: key only, only from the lab subnet, `sudo -n sh` |
| `pwremote` | Windows VMs | Patchwright over WinRM (NTLM, lab password) and SSH (lab key) |
| `svc-patchwright@pwlab.test` | domain | Patchwright over WinRM with Kerberos; admin through *Patchwright Server Admins* |
| `svc-ldap-read@pwlab.test` | domain | Patchwright's AD import (a plain user) |
| `labadmin` | every VM, and `PWLAB\labadmin` | you |

## Reset instead of rebuild

Each VM has a Production checkpoint `lab-baseline`, taken when its setup
(and domain join) finished. `.\Reset-PatchwrightLab.ps1 [-Name pw-ubuntu]`
restores it and starts the VM: updates, agents and test files are gone.
The suite does this before each transport stage. Reset pw-dc together
with its members (the default resets every lab VM). To rebuild one VM:
`.\Remove-PatchwrightLab.ps1 -Name pw-rocky`, then `New-PatchwrightLab.ps1`
again.

## If something goes wrong

- **A VM doesn't finish setup:** Hyper-V Manager -> Connect. Linux:
  `sudo cloud-init status --long`, `/var/log/cloud-init-output.log`.
  Windows: `C:\Lab\setup.log`, `C:\Windows\Panther\UnattendGC\setupact.log`.
- **ISO download returns a web page:** download it in a browser from the
  Microsoft Evaluation Center into `D:\ISOs` (`*SERVER*EVAL*.iso`).
- **"must not be sparse" on a Linux disk:** `fsutil sparse setflag <file> 0`.
- **No internet in the VMs:** `Get-NetNat` must list `PatchwrightLabNAT`;
  VPN clients sometimes block NAT.
- **Kerberos stage fails with a clock skew error:** the VMs take their time
  from the laptop (Hyper-V time sync); check the laptop's clock.
