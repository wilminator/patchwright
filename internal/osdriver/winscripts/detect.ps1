# Identify the Windows version. Get-WmiObject exists in every Windows
# PowerShell; Get-CimInstance is a fallback in case a remote shell is pwsh.
if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
    $os = Get-WmiObject -Class Win32_OperatingSystem
} else {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
}
Write-PWResult @{
    caption     = ([string]$os.Caption).Trim()
    version     = [string]$os.Version
    buildNumber = [string]$os.BuildNumber
}
