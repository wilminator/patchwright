# Uploaded and run as SYSTEM by a scheduled task (task-start.ps1).
# Uninstalls every KB that is installed now but was not in the baseline
# recorded before the patch job, then writes result.json.
# wusa exit codes: 0 done, 3010 done but needs a restart, 2359303 not
# installed; anything else failed (e.g. 87 for updates wusa cannot remove,
# such as servicing stack updates).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here 'result.json'
try {
    $p = Get-Content -LiteralPath (Join-Path $here 'params.json') -Raw | ConvertFrom-Json
    $baseline = @{}
    foreach ($kb in @($p.baseline)) { $baseline[[string]$kb] = $true }
    $results = @()
    $current = @(Get-HotFix | ForEach-Object { [string]$_.HotFixID } | Where-Object { $_ -match '^KB\d+$' } | Sort-Object -Unique)
    foreach ($kb in $current) {
        if ($baseline.ContainsKey($kb)) { continue }
        $args2 = @('/uninstall', ('/kb:' + $kb.Substring(2)), '/quiet', '/norestart')
        $proc = Start-Process -FilePath 'wusa.exe' -ArgumentList $args2 -Wait -PassThru
        $results += New-Object PSObject -Property @{ kb = $kb; exitCode = [int]$proc.ExitCode }
    }
    $msg = ConvertTo-Json -InputObject @{ results = $results } -Depth 4 -Compress
} catch {
    $msg = ConvertTo-Json -InputObject @{ error = [string]$_ } -Compress
}
Set-Content -LiteralPath ($out + '.tmp') -Value $msg -Encoding ASCII
Move-Item -LiteralPath ($out + '.tmp') -Destination $out -Force
