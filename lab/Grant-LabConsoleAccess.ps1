[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^S-1-5-[0-9-]+$')][string]$OperatorSid,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $projectRoot ('artifacts\lab-setup\'+$RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Name 'PfsenseLigth-Lab' -ErrorAction Stop
    $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx')) { throw 'Unexpected laboratory ownership.' }
    $sid=[Security.Principal.SecurityIdentifier]::new($OperatorSid)
    $operatorName=$sid.Translate([Security.Principal.NTAccount]).Value
    Grant-VMConnectAccess -VMId $vm.Id -UserName $operatorName -ErrorAction Stop
    $access=@(Get-VMConnectAccess -VMId $vm.Id -UserName $operatorName -ErrorAction Stop)
    if (-not $access.Count) { throw 'Console access not confirmed.' }
    $result=[ordered]@{status='console_access_granted';runId=$RunId;vm=$vm.Name;operatorSid=$OperatorSid;scope='this_vm_only';hyperVAdministratorsMembershipChanged=$false}
} catch { $result=[ordered]@{status='failed';runId=$RunId;message=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 3),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'console_access_granted') { exit 1 }
