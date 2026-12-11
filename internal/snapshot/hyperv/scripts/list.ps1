# list: every VM on this host with the facts Locate and the importer match
# on: id, name, state, guest IP addresses and, from KVP, the guest's FQDN
# and OS name.
try {
    # KVP ("key-value pair") data exchange: the integration services inside
    # the guest publish its FQDN, OS name and more to the host. Hyper-V's
    # cmdlets do not expose it, so read it through CIM. Best effort: a
    # guest without integration services, or a host where this query is
    # denied, simply has no FQDN/OS name.
    $kvp = @{}
    try {
        foreach ($c in @(Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName 'Msvm_KvpExchangeComponent')) {
            $items = @{}
            foreach ($x in @($c.GuestIntrinsicExchangeItems)) {
                if (-not $x) { continue }
                $doc = [xml]$x
                $n = $doc.SelectSingleNode("/INSTANCE/PROPERTY[@NAME='Name']/VALUE")
                $d = $doc.SelectSingleNode("/INSTANCE/PROPERTY[@NAME='Data']/VALUE")
                if ($n -and $d) { $items[$n.InnerText] = $d.InnerText }
            }
            # SystemName is the VM's GUID; hashtable keys ignore case.
            $kvp[[string]$c.SystemName] = $items
        }
    } catch {
        $kvp = @{}
    }
    $out = @()
    foreach ($vm in @(Hyper-V\Get-VM)) {
        # IPAddresses is filled in by the guest's integration services
        # (Data Exchange); it is empty for a VM that is off or has none.
        $ips = @()
        foreach ($a in @($vm.NetworkAdapters)) {
            foreach ($ip in @($a.IPAddresses)) {
                if ($ip) { $ips += [string]$ip }
            }
        }
        $fqdn = ''
        $os = ''
        $k = $kvp[[string]$vm.Id]
        if ($k) {
            $fqdn = [string]$k['FullyQualifiedDomainName']
            $os = [string]$k['OSName']
        }
        $out += @{
            id           = ([string]$vm.Id).ToLower()
            name         = $vm.Name
            state        = [string]$vm.State
            ips          = $ips
            fqdn         = $fqdn
            osName       = $os
            computerName = $vm.ComputerName
        }
    }
    Write-PWResult @{ host = $env:COMPUTERNAME; vms = $out }
} catch {
    Write-PWResult @{ error = $_.Exception.Message }
}
