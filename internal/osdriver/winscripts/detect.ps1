# Identify the Windows version and edition. Get-WmiObject exists in every
# Windows PowerShell; Get-CimInstance is a fallback in case a remote shell
# is pwsh.
if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
    $os = Get-WmiObject -Class Win32_OperatingSystem
} else {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
}
# The feature-update name ("24H2") and edition id ("EnterpriseS" = LTSC) are
# only in the registry. DisplayVersion exists from Windows 10 20H2 on;
# older Windows 10 / Server 2016-2019 have ReleaseId ("1809"); 2012 R2 has
# neither, so a missing value is not an error.
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
Write-PWResult @{
    caption          = ([string]$os.Caption).Trim()
    version          = [string]$os.Version
    buildNumber      = [string]$os.BuildNumber
    # 1 = workstation (client), 2 = domain controller, 3 = member/standalone server.
    productType      = [int]$os.ProductType
    editionID        = [string]$cv.EditionID
    displayVersion   = [string]$cv.DisplayVersion
    releaseId        = [string]$cv.ReleaseId
    installationType = [string]$cv.InstallationType
}
