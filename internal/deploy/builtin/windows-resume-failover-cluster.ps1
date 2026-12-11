# Patchwright built-in: Windows - resume (Failover Cluster node)
# Resumes this node (Resume-ClusterNode) and lets its roles fail back
# immediately, then waits for the node to report Up.
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
$node = $env:COMPUTERNAME
$deadline = (Get-Date).AddMinutes(10)
while ((Get-ClusterNode -Name $node).State -eq 'Down' -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 10 }
Resume-ClusterNode -Name $node -Failback Immediate | Out-Null
$state = (Get-ClusterNode -Name $node).State
Write-Output ('node ' + $node + ' is ' + $state)
if ($state -ne 'Up') { exit 1 }
Write-Output 'resume done'
