# Resume only the already-created, recorded exchange VHDX. No formatting.
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Import-Module Hyper-V -ErrorAction Stop
$vm=Get-VM -Name PfsenseLigth-Lab
. (Join-Path $root 'lab\Assert-OwnedLabDisks.ps1')
Assert-OwnedLabDisks -VM $vm -Root $root
if($vm.State.ToString() -ne 'Running' -or @(Get-VMHardDiskDrive -VM $vm).Count -ne 1){throw 'Single original disk required before exchange attachment'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2){throw 'Unexpected topology'}
foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')){if(@($adapters|Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name).SwitchType.ToString() -ne 'Private'){throw 'Private networks required'}}
$recordPath=Join-Path $root 'artifacts\offline\latest-exchange.json'
$record=Get-Content -LiteralPath $recordPath -Raw|ConvertFrom-Json
if($record.schemaVersion -ne 1 -or $record.purpose -ne 'factory_artifact_exchange' -or $record.exchangeId -notmatch '^[a-f0-9]{32}$' -or $record.relativeDirectory -cne ('artifacts\offline\exchange-'+$record.exchangeId) -or $record.vmId -ne $vm.Id.ToString() -or $record.sizeBytes -ne 8GB -or $record.productionApproved -ne $false -or $record.existingDisksModified -ne $false){throw 'Invalid exchange record'}
$directory=Join-Path $root $record.relativeDirectory
$path=Join-Path $directory 'factory-exchange.vhdx'
$item=Get-Item -LiteralPath $path
$vhd=Get-VHD -Path $path
if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $vhd.Path -ne $path -or $vhd.Size -ne 8GB -or $vhd.Attached -or $vhd.ParentPath -or $vhd.DiskIdentifier.ToString() -ne $record.diskIdentifier){throw 'Recorded new VHDX identity not proven'}
if(@(Get-VMDvdDrive -VM $vm|Where-Object {$_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq 2}).Count){throw 'Exchange slot occupied'}
$access=Join-Path $directory 'volume'
$mounted=$false;$accessAdded=$false
try{
 Mount-VHD -Path $path -NoDriveLetter;$mounted=$true
 $disk=Get-VHD -Path $path|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 $partition=Get-Partition -DiskNumber $disk.Number -PartitionNumber $record.partitionNumber
 if($binding.Path -ne $path -or $binding.DiskIdentifier.ToString() -ne $record.diskIdentifier -or $disk.IsBoot -or $disk.IsSystem -or $disk.Size -ne 8GB -or $disk.Guid -ne $record.gptDiskGuid -or $partition.Guid -ne $record.partitionGuid -or ($partition|Get-Volume).FileSystemLabel -ne 'ARTEXBUILD'){throw 'Exchange volume identity not proven'}
 Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\');$accessAdded=$true
 $record.controllerNumber=0;$record.controllerLocation=2
 $encoded=$record|ConvertTo-Json -Depth 7
 [IO.File]::WriteAllText((Join-Path $access 'exchange.json'),$encoded,[Text.UTF8Encoding]::new($false))
 if((Get-Content -LiteralPath (Join-Path $access 'exchange.json') -Raw) -cne $encoded){throw 'Exchange metadata readback failed'}
 [IO.File]::WriteAllText((Join-Path $directory 'exchange.json'),$encoded,[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText($recordPath,$encoded,[Text.UTF8Encoding]::new($false))
}finally{
 if($accessAdded){Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\')}
 if($mounted){Dismount-VHD -Path $path}
}
if(@(Get-VMHardDiskDrive -VM $vm).Count -ne 1 -or (Get-VHD -Path $path).Attached){throw 'Exchange binding changed before attach'}
Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 2 -Path $path
Assert-OwnedLabDisks -VM $vm -Root $root
@{status='attached';exchangeId=$record.exchangeId;existingDisksModified=$false;productionApproved=$false}|ConvertTo-Json -Compress
