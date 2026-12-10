# New virtual exchange disk only. Never accepts a physical disk number or path.
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $Apply){@{status='plan';sizeGiB=8;purpose='factory_artifact_exchange';existingDisksModified=$false}|ConvertTo-Json -Compress;return}
Import-Module Hyper-V -ErrorAction Stop
$vm=Get-VM -Name PfsenseLigth-Lab
$original=Join-Path $root 'lab\vm\PfsenseLigth-Lab.vhdx'
$disks=@(Get-VMHardDiskDrive -VM $vm)
if($vm.Id.ToString() -ne '4a72e797-ec6a-4408-88e3-6937bb6fca3a' -or $vm.State.ToString() -ne 'Running' -or $vm.ConfigurationLocation -ne (Join-Path $root 'lab\vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne $original){throw 'Owned laboratory VM with its single original disk required'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2){throw 'Private laboratory topology required'}
foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')){if(@($adapters|Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name).SwitchType.ToString() -ne 'Private'){throw 'Private laboratory topology required'}}
$sources=@(
 @{name='installer-base.iso';path=(Join-Path $root 'artifacts\media\netgate-installer-v1.2-RELEASE-amd64.iso');hash='f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96'},
 @{name='efi.img';path=(Join-Path $root 'artifacts\offline\boot-8bb1f1d7020c4f1288dc3ebc35dc4bb0\efi.img');hash='6cd8ce114bde1f453dbb20a018cd3baad04ef9ee39c923c7918ded858dc654bd'}
)
foreach($source in $sources){$info=Get-Item -LiteralPath $source.path;if($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $info.Length -ge 4GB -or (Get-FileHash -LiteralPath $source.path).Hash.ToLowerInvariant() -ne $source.hash){throw 'Verified original input required'}}
$id=[Guid]::NewGuid().ToString('N')
$directory=Join-Path $root ('artifacts\offline\exchange-'+$id)
if(Test-Path -LiteralPath $directory){throw 'New exchange directory required'}
New-Item -ItemType Directory -Path $directory|Out-Null
$vhdPath=Join-Path $directory 'factory-exchange.vhdx'
$access=Join-Path $directory 'volume'
New-Item -ItemType Directory -Path $access|Out-Null
$mounted=$false;$partition=$null
try{
 New-VHD -Path $vhdPath -SizeBytes 8GB -Dynamic|Out-Null
 $vhd=Get-VHD -Path $vhdPath
 if($vhd.Path -ne $vhdPath -or $vhd.Size -ne 8GB -or $vhd.ParentPath -or $vhd.Attached){throw 'Unexpected new VHD'}
 $identity=$vhd.DiskIdentifier.ToString()
 Mount-VHD -Path $vhdPath -NoDriveLetter;$mounted=$true
 $disk=Get-VHD -Path $vhdPath|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 if($binding.Path -ne $vhdPath -or $binding.DiskIdentifier.ToString() -ne $identity -or $disk.Size -ne 8GB -or $disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle.ToString() -ne 'RAW' -or $disk.BusType.ToString() -notin @('File Backed Virtual','FileBackedVirtual') -or @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue).Count -ne 0){throw 'Formatting refused: new virtual-disk identity not proven'}
 Initialize-Disk -Number $disk.Number -PartitionStyle GPT|Out-Null
 $partition=New-Partition -DiskNumber $disk.Number -UseMaximumSize
 $partition|Format-Volume -FileSystem FAT32 -NewFileSystemLabel ARTEXBUILD -Confirm:$false|Out-Null
 Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\')
 foreach($source in $sources){$target=Join-Path $access $source.name;Copy-Item -LiteralPath $source.path -Destination $target;if((Get-FileHash -LiteralPath $target).Hash.ToLowerInvariant() -ne $source.hash){throw 'Exchange input readback mismatch'}}
 $record=[ordered]@{schemaVersion=1;purpose='factory_artifact_exchange';exchangeId=$id;relativeDirectory=$directory.Substring($root.Length+1);diskIdentifier=$identity;gptDiskGuid=(Get-Disk -Number $disk.Number).Guid;partitionGuid=$partition.Guid;partitionNumber=$partition.PartitionNumber;volumeLabel='ARTEXBUILD';sizeBytes=8GB;vmId=$vm.Id.ToString();controllerNumber=0;controllerLocation=2;sourceFiles=@($sources|ForEach-Object{@{name=$_.name;sha256=$_.hash}});existingDisksModified=$false;productionApproved=$false}
 $encoded=$record|ConvertTo-Json -Depth 7
 [IO.File]::WriteAllText((Join-Path $access 'exchange.json'),$encoded,[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $directory 'exchange.json'),$encoded,[Text.UTF8Encoding]::new($false))
}finally{
 if($partition){Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\') -ErrorAction SilentlyContinue}
 if($mounted){Dismount-VHD -Path $vhdPath}
}
if(@(Get-VMHardDiskDrive -VM $vm).Count -ne 1 -or (Get-VHD -Path $vhdPath).Attached){throw 'Unexpected VM or exchange binding before attach'}
[IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\latest-exchange.json'),$encoded,[Text.UTF8Encoding]::new($false))
Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 2 -Path $vhdPath
$attached=@(Get-VMHardDiskDrive -VM $vm|Where-Object Path -eq $vhdPath)
if($attached.Count -ne 1 -or $attached[0].ControllerNumber -ne 0 -or $attached[0].ControllerLocation -ne 2){throw 'Exchange attachment not confirmed'}
@{status='attached';exchangeId=$id;existingDisksModified=$false;productionApproved=$false}|ConvertTo-Json -Compress
