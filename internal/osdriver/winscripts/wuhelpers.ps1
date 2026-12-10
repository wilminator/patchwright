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
