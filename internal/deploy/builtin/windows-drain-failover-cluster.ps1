# Patchwright built-in: Windows - drain (Failover Cluster node)
# Pauses this node and moves its roles away (Suspend-ClusterNode -Drain),
# waiting until the drain finished. Needs the FailoverClusters module
# (the Failover Clustering feature) and the permission to manage the cluster.
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
$node = $env:COMPUTERNAME
$state = (Get-ClusterNode -Name $node).State
Write-Output ('node ' + $node + ' is ' + $state)
if ($state -ne 'Up') { Write-Output 'node is not Up; nothing to drain'; exit 0 }
Suspend-ClusterNode -Name $node -Drain -Wait | Out-Null
$n = Get-ClusterNode -Name $node
Write-Output ('node ' + $node + ' state ' + $n.State + ', drain status ' + $n.DrainStatus)
$left = @(Get-ClusterGroup | Where-Object { $_.OwnerNode.Name -eq $node -and $_.Name -ne 'Available Storage' })
if ($left.Count -gt 0) {
    foreach ($g in $left) { Write-Output ('role still on this node: ' + $g.Name) }
    exit 1
}
Write-Output 'drain done: no roles left on this node'
