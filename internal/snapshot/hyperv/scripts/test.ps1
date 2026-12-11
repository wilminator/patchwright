# test: is the Hyper-V module installed, and may this account use it?
# Get-VM run by an unprivileged account returns an empty list rather than
# an error, so the group membership has to be checked explicitly.
try {
    if (-not (Get-Module -ListAvailable -Name 'Hyper-V')) {
        Write-PWResult @{ module = $false; host = $env:COMPUTERNAME }
        return
    }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($me)
    # Well-known SIDs, so the check works on non-English Windows where the
    # groups have translated names. S-1-5-32-544 = Administrators,
    # S-1-5-32-578 = Hyper-V Administrators, S-1-5-18 = LocalSystem.
    $admin = $p.IsInRole((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $hv = $p.IsInRole((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-578')))
    $system = ($me.User.Value -eq 'S-1-5-18')
    $count = @(Hyper-V\Get-VM).Count
    Write-PWResult @{
        module      = $true
        host        = $env:COMPUTERNAME
        user        = $me.Name
        admin       = $admin
        hyperVAdmin = $hv
        system      = $system
        vmCount     = $count
    }
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
