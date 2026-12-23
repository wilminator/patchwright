# Offline update scan: ask the Windows Update Agent which updates apply using
# Microsoft's signed scan package (wsusscn2.cab) instead of a WSUS or
# Microsoft Update server. Nothing is contacted; the cab holds the update
# metadata. $PW.cab is the file Patchwright copied to this server.
$cab = [string]$PW.cab
if (-not (Test-Path -LiteralPath $cab)) { throw "the scan package $cab is not on this server" }
# The cab must be signed by Microsoft. Anything else is refused.
$sig = Get-AuthenticodeSignature -LiteralPath $cab
$signer = ''
if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
if ($sig.Status -ne 'Valid' -or $signer -notmatch 'O=Microsoft Corporation') {
    throw "the scan package is not validly signed by Microsoft (status $($sig.Status), signer $signer)"
}
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'Patchwright'
$mgr = New-Object -ComObject Microsoft.Update.ServiceManager
$svc = $mgr.AddScanPackageService('Patchwright offline scan', $cab, 1)
try {
    $searcher = $session.CreateUpdateSearcher()
    $searcher.ServerSelection = 3
    $searcher.ServiceID = [string]$svc.ServiceID
    $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $list = New-Object System.Collections.ArrayList
    foreach ($u in $res.Updates) { [void]$list.Add((ConvertTo-PWUpdate $u)) }
    Write-PWResult @{ resultCode = [int]$res.ResultCode; updates = $list; source = 'offline' }
} finally {
    try { $mgr.RemoveService([string]$svc.ServiceID) } catch { }
}
