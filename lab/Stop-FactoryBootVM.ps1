# Graceful shutdown of the recorded, disconnected boot fixture only.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [Parameter(Mandatory=$true)][guid]$ExpectedVmId,
 [switch]$StatusOnly
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 Import-Module Hyper-V -ErrorAction Stop
 $record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\factory-boot-vm.json') -Raw|ConvertFrom-Json
 if($record.schemaVersion -ne 1 -or $record.vmId -ne $ExpectedVmId.ToString() -or $record.vmName -notmatch '^PfsenseLigth-FactoryBoot[1-4]$' -or $record.configurationLocation -ne (Join-Path $root ('lab\vm\'+$record.vmName)) -or $record.diskPath -notmatch ('^'+[regex]::Escape($root)+'[\\/]artifacts[\\/]offline[\\/]bootfixture-[0-9]{1,12}[\\/]boot-disk[.]vhd$') -or $record.labOnly -ne $true -or $record.productionApproved -ne $false){throw 'Explicitly identified laboratory boot fixture required'}
 $vm=Get-VM -Name $record.vmName
 $disks=@(Get-VMHardDiskDrive -VM $vm);$nics=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Id.ToString() -ne $ExpectedVmId.ToString() -or $vm.ConfigurationLocation -ne $record.configurationLocation -or $disks.Count -ne 1 -or $disks[0].Path -ne $record.diskPath -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Exact disconnected boot-test VM required'}
 if($StatusOnly){
  $result=@{status=$vm.State.ToString();vmId=$vm.Id.ToString();readOnly=$true;hardPowerOffUsed=$false;otherVMsModified=$false;productionApproved=$false}
  [IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
  return
 }
 if($vm.State.ToString() -eq 'Paused'){Resume-VM -VM $vm;$vm=Get-VM -Name $vm.Name}
 if($vm.State.ToString() -eq 'Running'){
  $job=Stop-VM -VM $vm -AsJob
  $null=Wait-Job -Job $job -Timeout 25
 }
 $state=(Get-VM -Name $vm.Name).State.ToString()
 $result=@{status=$state;vmId=$vm.Id.ToString();hardPowerOffUsed=$false;otherVMsModified=$false;productionApproved=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;hardPowerOffUsed=$false}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
