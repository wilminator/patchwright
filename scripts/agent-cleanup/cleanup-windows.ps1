<#
cleanup-windows.ps1 - remove patchwright-agent from a Windows host WITHOUT
the agent binary. Use it for orphaned or broken installs (binary deleted,
install.json lost, agent revoked on the server, ...). Patchwright's server
runs this same text over WinRM/SSH when it removes an agent that is offline.

Usage (elevated PowerShell 4.0 or later):
  powershell -ExecutionPolicy Bypass -File cleanup-windows.ps1 [-Purge] [-KeepAccount]

  -Purge        also delete C:\ProgramData\Patchwright\agent (identity, log)
  -KeepAccount  keep the patchwright-svc account (its logon rights and
                Administrators membership are still removed)

Safe to run several times: every step ignores "already gone".

The local account is deleted only if it is ours: install.json says install
created it, or (with no install.json) its description is the one install
sets. A group managed service account (gMSA) belongs to Active Directory
and is never deleted; only the rights and group membership are taken back.
#>
param([switch]$Purge, [switch]$KeepAccount)

$ErrorActionPreference = 'Continue'
$ServiceName = 'PatchwrightAgent'
$DefaultAccount = 'patchwright-svc'
$AccountDescription = 'Patchwright agent service account'
$ProgramData = $env:ProgramData; if (-not $ProgramData) { $ProgramData = 'C:\ProgramData' }
$ProgramFiles = $env:ProgramFiles; if (-not $ProgramFiles) { $ProgramFiles = 'C:\Program Files' }
$ConfigDir = Join-Path $ProgramData 'Patchwright\agent'
$BinDir = Join-Path $ProgramFiles 'Patchwright'
$Record = Join-Path $ConfigDir 'install.json'
# The rights install grants (internal/agent/install/windows.go WindowsRights).
$Rights = @('SeServiceLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyNetworkLogonRight')

function Say($msg) { Write-Output "patchwright-cleanup: $msg" }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error 'cleanup-windows.ps1 must run elevated (as an Administrator)'
  exit 1
}

# 1. Service and any running agent process.
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
  if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue }
  & sc.exe delete $ServiceName | Out-Null
}
Get-Process -Name 'patchwright-agent' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Say 'service removed'

# 2. Work out which account install used and whether it is ours to delete.
$runAs = ''; $account = ''; $created = $false
if (Test-Path $Record) {
  try {
    $r = Get-Content -Raw -Path $Record | ConvertFrom-Json
    $runAs = [string]$r.run_as; $account = [string]$r.account; $created = [bool]$r.created
  } catch { Say "cannot parse $Record ($_); falling back to defaults" }
}
if (-not $runAs) {
  $runAs = 'service'; $account = $DefaultAccount
  try {
    $u = [ADSI]("WinNT://./" + $DefaultAccount + ",user")
    $created = ([string]$u.Description -eq $AccountDescription)
    if (-not $created) { Say "account $DefaultAccount exists but was not created by install; leaving it" }
  } catch { $created = $false }  # no such user
}
$account = $account -replace '^\.\\', ''

# Removing user rights has no PowerShell 4 cmdlet; call the LSA API.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PwLsa {
  [StructLayout(LayoutKind.Sequential)]
  struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)]
  struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
  [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr handle);
  [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr handle, byte[] sid, bool allRights, LSA_UNICODE_STRING[] rights, uint count);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
  [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
  public static int RemoveRights(byte[] sid, string[] rights) {
    LSA_OBJECT_ATTRIBUTES attrs = new LSA_OBJECT_ATTRIBUTES();
    attrs.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
    IntPtr h;
    uint st = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x000F0FFF, out h);
    if (st != 0) { return LsaNtStatusToWinError(st); }
    LSA_UNICODE_STRING[] arr = new LSA_UNICODE_STRING[rights.Length];
    for (int i = 0; i < rights.Length; i++) {
      arr[i].Buffer = Marshal.StringToHGlobalUni(rights[i]);
      arr[i].Length = (ushort)(rights[i].Length * 2);
      arr[i].MaximumLength = (ushort)(arr[i].Length + 2);
    }
    st = LsaRemoveAccountRights(h, sid, false, arr, (uint)arr.Length);
    for (int i = 0; i < arr.Length; i++) { Marshal.FreeHGlobal(arr[i].Buffer); }
    LsaClose(h);
    int err = LsaNtStatusToWinError(st);
    return err == 2 ? 0 : err; // 2 = the account holds no rights: nothing to do
  }
}
'@

# 3. Rights, Administrators membership, account.
if ($runAs -eq 'service' -or $runAs -eq 'gmsa') {
  $sid = $null
  try { $sid = (New-Object Security.Principal.NTAccount($account)).Translate([Security.Principal.SecurityIdentifier]) } catch { }
  if ($sid) {
    $bytes = New-Object byte[] $sid.BinaryLength
    $sid.GetBinaryForm($bytes, 0)
    # Rights first: once the account is deleted its policy entries would
    # linger as a bare SID.
    $rc = [PwLsa]::RemoveRights($bytes, $Rights)
    if ($rc -ne 0) { Say "removing logon rights failed (Win32 error $rc)" } else { Say "logon rights removed from $account" }
    if ($created -and $runAs -eq 'service' -and -not $KeepAccount) {
      try { ([ADSI]"WinNT://.").Delete('user', $account); Say "account $account removed" }
      catch { Say "deleting account $account failed: $_" }
    } else {
      # Kept or not ours: only take back the admin membership we granted.
      try {
        $admins = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        ([ADSI]("WinNT://./" + $admins + ",group")).Remove("WinNT://" + $sid.Value)
        Say "$account removed from $admins"
      } catch { }  # not a member
      Say "keeping account $account"
    }
  } else {
    Say "account $account not found; nothing to remove"
  }
}

# 4. Binary.
Remove-Item -Force -ErrorAction SilentlyContinue -Path (Join-Path $BinDir 'patchwright-agent.exe'), (Join-Path $BinDir 'patchwright-agent.exe.new')
if ((Test-Path $BinDir) -and -not (Get-ChildItem -Force $BinDir)) { Remove-Item -Force $BinDir }
Say 'binary removed'

# 5. Identity, config and log.
if ($Purge) {
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -Path $ConfigDir
  $parent = Split-Path $ConfigDir
  if ((Test-Path $parent) -and -not (Get-ChildItem -Force $parent)) { Remove-Item -Force $parent }
  Say "config directory $ConfigDir removed"
}

Say 'done'
exit 0
