<#
.SYNOPSIS
  Dot-sourced by the lab entry scripts: when not elevated, relaunches the
  calling script as Administrator (one UAC prompt), waits, and exits with its
  exit code. When already elevated it does nothing.
#>
function Invoke-SelfElevate([string]$ScriptPath, [hashtable]$BoundParameters) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { return }
    $quote = { param($v) "'" + ([string]$v).Replace("'", "''") + "'" }
    $parts = foreach ($k in $BoundParameters.Keys) {
        $v = $BoundParameters[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { "-$k" } }
        elseif ($v -is [bool]) { "-${k}:`$$v" }
        elseif ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { "-$k " + ((@($v) | ForEach-Object { & $quote $_ }) -join ',') }
        else { "-$k " + (& $quote $v) }
    }
    $cmd = "Set-Location -LiteralPath $(& $quote (Get-Location).Path); & $(& $quote $ScriptPath) $($parts -join ' '); exit `$LASTEXITCODE"
    Write-Host 'Not elevated: relaunching as Administrator (accept the UAC prompt)...' -ForegroundColor Yellow
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd)
    exit $p.ExitCode
}
