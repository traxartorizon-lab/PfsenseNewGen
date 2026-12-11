# Graceful shutdown of the single failed, disconnected boot fixture only.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-FactoryBoot1
 $disks=@(Get-VMHardDiskDrive -VM $vm);$nics=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Id.ToString() -ne '6ebcdc05-a984-43d9-9676-c61b7d66f6a8' -or $vm.ConfigurationLocation -ne (Join-Path $root 'lab\vm\PfsenseLigth-FactoryBoot1') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $root 'artifacts\offline\bootfixture-362876434\boot-disk.vhd') -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Exact disconnected boot-test VM required'}
 if($vm.State.ToString() -eq 'Running'){
  $job=Stop-VM -VM $vm -AsJob
  $null=Wait-Job -Job $job -Timeout 25
 }
 $state=(Get-VM -Name $vm.Name).State.ToString()
 $result=@{status=$state;vmId=$vm.Id.ToString();hardPowerOffUsed=$false;otherVMsModified=$false;productionApproved=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;hardPowerOffUsed=$false}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
