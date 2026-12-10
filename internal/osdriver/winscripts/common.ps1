# Shared helpers, prepended to every Patchwright Windows script.
# Target: Windows PowerShell 4.0 (Server 2012 R2) through 5.1.

# Stop on the first error so a failure never looks like an empty result.
$ErrorActionPreference = 'Stop'
# Progress records travel back over WinRM as CLIXML noise; switch them off.
$ProgressPreference = 'SilentlyContinue'

# Category IDs are stable GUIDs, unlike category names which are localized.
# Security Updates, Critical Updates.
$PWSecurityCategoryIds = @('0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4')

# Write-PWResult prints exactly one JSON document between marker lines so the
# Go side can ignore any banner, warning or stray output around it.
# -InputObject (not the pipeline) keeps PowerShell from unrolling arrays.
function Write-PWResult {
    param($Object)
    $json = ConvertTo-Json -InputObject $Object -Depth 4 -Compress
    Write-Output '===PW-BEGIN==='
    Write-Output $json
    Write-Output '===PW-END==='
}

# Invoke-PWNative runs an .exe and captures its exit code and output.
# Native stderr becomes an error record in Windows PowerShell; with
# ErrorActionPreference=Stop that would abort the script, so relax it here.
function Invoke-PWNative {
    param([string]$FilePath, [string[]]$ArgumentList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $FilePath $ArgumentList 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    New-Object PSObject -Property @{ ExitCode = $code; Output = ($lines -join "`n") }
}

# ConvertTo-PWUpdate flattens a WUA IUpdate COM object into a plain hashtable
# that ConvertTo-Json can serialize. Every value is cast to a plain type
# because COM and ETS-decorated values serialize unpredictably.
function ConvertTo-PWUpdate {
    param($Update)
    $kbs = @()
    foreach ($k in $Update.KBArticleIDs) { $kbs += [string]$k }
    $cats = @()
    $catIds = @()
    $security = $false
    foreach ($c in $Update.Categories) {
        $cats += [string]$c.Name
        $id = ([string]$c.CategoryID).ToLowerInvariant()
        $catIds += $id
        if ($PWSecurityCategoryIds -contains $id) { $security = $true }
    }
    $reboot = 0
    try { $reboot = [int]$Update.InstallationBehavior.RebootBehavior } catch { $reboot = 0 }
    @{
        title          = [string]$Update.Title
        updateId       = [string]$Update.Identity.UpdateID
        kbs            = $kbs
        severity       = [string]$Update.MsrcSeverity
        categories     = $cats
        categoryIds    = $catIds
        security       = $security
        rebootBehavior = $reboot
    }
}

