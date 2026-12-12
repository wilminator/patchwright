# Windows Update Agent helpers, included by scripts that work with IUpdate
# objects (updates.ps1 and the install worker).

# Category IDs are stable GUIDs, unlike category names which are localized.
# Security Updates, Critical Updates.
$PWSecurityCategoryIds = @('0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4')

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

# --- Update source (docs/windows-update-source.md) ---
# The Microsoft Update service: Windows plus other Microsoft products.
# This GUID is fixed and documented by Microsoft.
$PWMicrosoftUpdateServiceId = '7971f918-a847-4430-9279-4a52d1efe18d'

# Set-PWServerSelection points an IUpdateSearcher at the requested source.
# Only the searcher has these properties; the updates it returns download
# from the service they were found on.
#   ServerSelection 0 (ssDefault)       - whatever the device is configured
#                                         for: WSUS when its policy is set
#   ServerSelection 2 (ssWindowsUpdate) - Windows Update, bypassing WSUS
#   ServerSelection 3 (ssOthers)        - the service named by ServiceID;
#                                         we use it for Microsoft Update
# 'device' or an empty value leaves the object alone, so the device's own
# configuration applies exactly as before this setting existed.
function Set-PWServerSelection {
    param($Target, [string]$Source)
    if ($Source -eq 'windows_update') {
        $Target.ServerSelection = 2
    } elseif ($Source -eq 'microsoft_update') {
        $Target.ServerSelection = 3
        $Target.ServiceID = $PWMicrosoftUpdateServiceId
    }
}

# Test-PWMicrosoftUpdateRegistered reports whether the Microsoft Update
# service is registered with the Windows Update Agent on this machine.
function Test-PWMicrosoftUpdateRegistered {
    $sm = New-Object -ComObject Microsoft.Update.ServiceManager
    foreach ($s in $sm.Services) {
        if (([string]$s.ServiceID).ToLowerInvariant() -eq $PWMicrosoftUpdateServiceId) { return $true }
    }
    return $false
}
