[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9\\:{}_.-]{1,256}$')][string]$WANAdapterId,
 [ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [switch]$Apply
)
$ErrorActionPreference='Stop'
if (-not $Apply) { '{"status":"plan_only","action":"return_build_wan_to_private_switch","aclRetained":true}'; return }
if ([string]::IsNullOrEmpty($RunId)) { throw 'RunId required.' }
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $projectRoot ('artifacts\lab-setup\'+$RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
$scopeValidated=$false
try {
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab -ErrorAction Stop
 $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
 if ($vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx')) { throw 'Unexpected laboratory ownership.' }
 $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
 $wan=@($adapters | Where-Object Id -eq $WANAdapterId)
 $lan=@($adapters | Where-Object { $_.Id -ne $WANAdapterId -and $_.SwitchName -eq 'PfsenseLigth-TestLAN' })
 if ($adapters.Count -ne 2 -or $wan.Count -ne 1 -or $lan.Count -ne 1) { throw 'Unexpected laboratory topology.' }
 $scopeValidated=$true
 Disconnect-VMNetworkAdapter -VMNetworkAdapter $wan[0] -ErrorAction Stop
 $switch=Get-VMSwitch -Name PfsenseLigth-BuildWAN -ErrorAction Stop
 if ($switch.SwitchType.ToString() -ne 'Private') { throw 'Build WAN switch is not Private; WAN remains disconnected.' }
 Connect-VMNetworkAdapter -VMNetworkAdapter $wan[0] -VMSwitch $switch -ErrorAction Stop
 $current=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop | Where-Object Id -eq $WANAdapterId)
 if ($current.Count -ne 1 -or $current[0].SwitchId -ne $switch.Id -or (Get-VMSwitch -Id $switch.Id -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Private connection not confirmed.' }
 $result=@{status='private';runId=$RunId;uplink=$false;aclRetained=$true}
} catch {
 $message=$_.Exception.Message
 if ($scopeValidated) { try { Disconnect-VMNetworkAdapter -VMNetworkAdapter $wan[0] -ErrorAction Stop } catch { $message+='; disconnect not confirmed.' } }
 $result=@{status='failed';runId=$RunId;message=$message}
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'private') { exit 1 }
