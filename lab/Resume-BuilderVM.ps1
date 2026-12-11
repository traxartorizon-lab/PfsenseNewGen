# Resume only the original, privately connected construction VM.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab
 . (Join-Path $PSScriptRoot 'Assert-OwnedLabDisks.ps1')
 Assert-OwnedLabDisks -VM $vm -Root $root
 $disks=@(Get-VMHardDiskDrive -VM $vm);$nics=@(Get-VMNetworkAdapter -VM $vm)
 if($disks.Count -ne 1 -or $nics.Count -ne 2){throw 'Single original disk and two private NICs required'}
 foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')){if(@($nics|Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name).SwitchType.ToString() -ne 'Private'){throw 'Private builder topology changed'}}
 $before=$vm.State.ToString()
 switch($before){
  'Off' {
   $dvd=@(Get-VMDvdDrive -VM $vm)
   if($dvd.Count -ne 1){throw 'Single owned DVD required'}
   if(-not [string]::IsNullOrEmpty([string]$dvd[0].Path)){
    $prefix=(Join-Path $root 'artifacts')+'\'
    if(-not $dvd[0].Path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or $dvd[0].Path -notmatch '(factory-tools|pfsense-ligth-native-data)[.]iso$'){throw 'Unexpected builder DVD'}
    Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path $null
   }
   Set-VMFirmware -VMName $vm.Name -FirstBootDevice $disks[0]
   Start-VM -VM $vm
  }
  'Saved' {Start-VM -VM $vm}
  'Paused' {Resume-VM -VM $vm}
  'Running' {}
  default {throw ('Builder state requires inspection: '+$before+'; '+$vm.Status)}
 }
 $current=Get-VM -Name $vm.Name
 $result=@{status=$current.State.ToString();previousState=$before;vmId=$vm.Id.ToString();privateNICs=2;otherVMsModified=$false;guestBootVerified=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
