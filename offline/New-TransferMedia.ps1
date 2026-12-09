# Creates and formats only a newly allocated, path-verified virtual disk.
# No existing host disk, partition, volume or file is a valid target.
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $Apply){@{status='plan';sizeGiB=8;format='FAT32';existingDisksModified=$false;requires='verified sealed capture and EFI image'}|ConvertTo-Json -Compress;return}
Import-Module Hyper-V -ErrorAction Stop
$capture=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-capture.json') -Raw|ConvertFrom-Json
if($capture.independentDecompressionVerified -ne $true -or $capture.identitiesPending -ne $true -or $capture.relativeDirectory -notmatch '^artifacts[\\/]offline[\\/]capture-[a-f0-9]{32}$'){throw 'A verified sealed capture is required'}
$captureDir=Join-Path $root $capture.relativeDirectory
$efiRecords=@(Get-ChildItem -LiteralPath (Join-Path $root 'artifacts\offline') -Directory -Filter 'boot-*'|ForEach-Object{Join-Path $_.FullName 'verification.json'}|Where-Object{Test-Path -LiteralPath $_})
if($efiRecords.Count -ne 1){throw 'Exactly one verified original EFI image must be selected'}
$efi=Get-Content -LiteralPath $efiRecords[0] -Raw|ConvertFrom-Json
$sources=@(
 @{name='installer-base.iso';path=(Join-Path $root 'artifacts\media\netgate-installer-v1.2-RELEASE-amd64.iso');hash='f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96'},
 @{name='disk.raw.gz';path=(Join-Path $captureDir 'disk.raw.gz');hash=$capture.compressedSha256},
 @{name='efi.img';path=(Join-Path (Split-Path $efiRecords[0]) 'efi.img');hash=$efi.efiSha256}
)
foreach($source in $sources){
 $info=Get-Item -LiteralPath $source.path -ErrorAction Stop
 if($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $info.Length -ge 4GB -or $source.hash -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $info.FullName).Hash.ToLowerInvariant() -ne $source.hash){throw 'Unsafe, oversized or changed transfer source'}
}
$id=[Guid]::NewGuid().ToString('N');$dir=Join-Path $root ('artifacts\offline\transfer-'+$id)
if(Test-Path -LiteralPath $dir){throw 'Transfer directory must be new'}
New-Item -ItemType Directory -Path $dir|Out-Null
$vhdPath=Join-Path $dir 'transfer.vhdx';$accessPath=Join-Path $dir 'volume'
New-Item -ItemType Directory -Path $accessPath|Out-Null
$mounted=$false;$partition=$null
try{
 New-VHD -Path $vhdPath -SizeBytes 8GB -Dynamic -ErrorAction Stop|Out-Null
 $vhd=Get-VHD -Path $vhdPath
 if($vhd.Size -ne 8GB -or $vhd.ParentPath -or $vhd.Attached -or $vhd.Path -ne $vhdPath){throw 'Unexpected newly created VHD'}
 $diskId=$vhd.DiskIdentifier.ToString()
 Mount-VHD -Path $vhdPath -NoDriveLetter -ErrorAction Stop;$mounted=$true
 $disk=Get-VHD -Path $vhdPath|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 if($binding.Path -ne $vhdPath -or $binding.DiskIdentifier.ToString() -ne $diskId -or $disk.Size -ne 8GB -or $disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle.ToString() -ne 'RAW' -or $disk.BusType.ToString() -notin @('File Backed Virtual','FileBackedVirtual') -or @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue).Count -ne 0){throw 'Formatting refused: new virtual-disk identity not proven'}
 # Identity checks above are mandatory immediately before destructive cmdlets.
 Initialize-Disk -Number $disk.Number -PartitionStyle GPT -ErrorAction Stop|Out-Null
 $partition=New-Partition -DiskNumber $disk.Number -UseMaximumSize -ErrorAction Stop
 $volume=$partition|Format-Volume -FileSystem FAT32 -NewFileSystemLabel ARTEXBUILD -Confirm:$false -ErrorAction Stop
 Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($accessPath+'\') -ErrorAction Stop
 foreach($source in $sources){
  $target=Join-Path $accessPath $source.name
  Copy-Item -LiteralPath $source.path -Destination $target -ErrorAction Stop
  if((Get-FileHash -LiteralPath $target).Hash.ToLowerInvariant() -ne $source.hash){throw 'Transfer readback mismatch'}
 }
 $record=[ordered]@{schemaVersion=1;transferId=$id;diskIdentifier=$diskId;gptDiskGuid=(Get-Disk -Number $disk.Number).Guid;relativeDirectory=$dir.Substring($root.Length+1);volumeLabel='ARTEXBUILD';capture=$capture;sources=@($sources|ForEach-Object{@{name=$_.name;sha256=$_.hash}});existingHostDisksModified=$false}
 [IO.File]::WriteAllText((Join-Path $accessPath 'transfer.json'),($record|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $dir 'transfer.json'),($record|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}finally{
 if($partition){Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($accessPath+'\') -ErrorAction SilentlyContinue}
 if($mounted){Dismount-VHD -Path $vhdPath -ErrorAction Stop}
}
[IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\latest-transfer.json'),($record|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
@{status='created';transferId=$id;path=$vhdPath;existingHostDisksModified=$false}|ConvertTo-Json -Compress
