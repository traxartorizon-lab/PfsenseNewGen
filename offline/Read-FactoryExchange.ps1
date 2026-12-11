# Import only factory artifacts from the recorded exchange VHDX, mounted read-only.
[CmdletBinding()]
param([switch]$Apply,[ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256,[ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedImageSha256,[ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCompressedSha256,[ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedMetadataSha256,[ValidatePattern('^[a-f0-9]{32}$')][string]$ExpectedBuildId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $Apply){@{status='plan';purpose='verify_factory_export';hostMountReadOnly=$true;existingDisksModified=$false}|ConvertTo-Json -Compress;return}
$metadataMode=-not [string]::IsNullOrEmpty($ExpectedMetadataSha256)
if(-not $ExpectedFrameSha256 -or ($metadataMode -and -not $ExpectedBuildId) -or (-not $metadataMode -and (-not $ExpectedImageSha256 -or -not $ExpectedCompressedSha256 -or $ExpectedBuildId))){throw 'Inspected completion frame and either pinned metadata/build or both image digests required'}
Import-Module Hyper-V -ErrorAction Stop
$vm=Get-VM -Name PfsenseLigth-Lab
. (Join-Path $root 'lab\Assert-OwnedLabDisks.ps1')
Assert-OwnedLabDisks -VM $vm -Root $root
$captureId=[guid]::NewGuid().ToString('N')
& (Join-Path $root 'lab\Invoke-LabMenu.ps1') -Action Snapshot -RunId $captureId
$capture=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$captureId+'.json')) -Raw|ConvertFrom-Json
if($capture.status -ne 'captured' -or $capture.frameSha256 -ne $ExpectedFrameSha256){throw 'Guest completion frame changed; inspect before detaching'}
$record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-exchange.json') -Raw|ConvertFrom-Json
if($record.schemaVersion -ne 1 -or $record.purpose -ne 'factory_artifact_exchange' -or $record.exchangeId -notmatch '^[a-f0-9]{32}$' -or $record.relativeDirectory -cne ('artifacts\offline\exchange-'+$record.exchangeId) -or $record.vmId -ne $vm.Id.ToString() -or $record.sizeBytes -ne 8GB -or $record.productionApproved -ne $false -or $record.existingDisksModified -ne $false){throw 'Invalid exchange record'}
$path=Join-Path (Join-Path $root $record.relativeDirectory) 'factory-exchange.vhdx'
$attached=@(Get-VMHardDiskDrive -VM $vm|Where-Object Path -eq $path)
if($attached.Count -eq 1){Remove-VMHardDiskDrive -VMHardDiskDrive $attached[0]}elseif($attached.Count -ne 0){throw 'Unexpected exchange attachments'}
if(@(Get-VMHardDiskDrive -VM $vm).Count -ne 1 -or (Get-VHD -Path $path).Attached){throw 'Exchange detachment not verified'}
$item=Get-Item -LiteralPath $path
$vhd=Get-VHD -Path $path
if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $vhd.Path -ne $path -or $vhd.Size -ne 8GB -or $vhd.ParentPath -or $vhd.DiskIdentifier.ToString() -ne $record.diskIdentifier){throw 'Detached exchange identity not proven'}
$access=Join-Path (Join-Path $root $record.relativeDirectory) 'volume'
$mounted=$false;$accessAdded=$false
try{
 Mount-VHD -Path $path -ReadOnly -NoDriveLetter;$mounted=$true
 $disk=Get-VHD -Path $path|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 $partition=Get-Partition -DiskNumber $disk.Number -PartitionNumber $record.partitionNumber
 if($binding.Path -ne $path -or $binding.DiskIdentifier.ToString() -ne $record.diskIdentifier -or -not $disk.IsReadOnly -or $disk.IsBoot -or $disk.IsSystem -or $disk.Size -ne 8GB -or $disk.Guid -ne $record.gptDiskGuid -or $partition.Guid -ne $record.partitionGuid -or ($partition|Get-Volume).FileSystemLabel -ne 'ARTEXBUILD'){throw 'Read-only exchange volume identity not proven'}
 Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\');$accessAdded=$true
 $export=Join-Path $access ('export-'+$record.exchangeId)
 $entries=@(Get-ChildItem -LiteralPath $export -Force)
 if($entries.Count -ne 2 -or @($entries|Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $_.Name -notin @('filesystem.json','rootfs.ufs.gz')}).Count){throw 'Unexpected export entries'}
 $reportPath=Join-Path $export 'filesystem.json'
 if((Get-Item -LiteralPath $reportPath).Length -gt 16384){throw 'Oversized export report'}
 if($metadataMode -and (Get-FileHash -LiteralPath $reportPath).Hash.ToLowerInvariant() -cne $ExpectedMetadataSha256){throw 'Export metadata differs from the digest inspected on the guest console'}
 $report=Get-Content -LiteralPath $reportPath -Raw|ConvertFrom-Json
 if($metadataMode){$build=$ExpectedBuildId}else{$tree=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\assembled-tree.json') -Raw|ConvertFrom-Json;$build=$tree.sourceBuildId}
 if($report.schemaVersion -ne 1 -or $report.exchangeId -ne $record.exchangeId -or $report.sourceBuildId -ne $build -or (-not $metadataMode -and $report.treeSha256 -ne $tree.treeSha256) -or $report.treeSha256 -notmatch '^[a-f0-9]{64}$' -or $report.imageBytes -ne 4GB -or $report.compressedBytes -lt 1 -or $report.compressedBytes -ge 4GB -or $report.readbackVerified -ne $true -or $report.labOnly -ne $true -or $report.productionApproved -ne $false -or $report.imageSha256 -notmatch '^[a-f0-9]{64}$' -or $report.compressedSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Export does not match the pinned verified factory build'}
 if(-not $metadataMode -and ($report.imageSha256 -cne $ExpectedImageSha256 -or $report.compressedSha256 -cne $ExpectedCompressedSha256)){throw 'Export differs from the digests inspected on the guest console'}
 $compressed=Join-Path $export 'rootfs.ufs.gz'
 if((Get-Item -LiteralPath $compressed).Length -ne $report.compressedBytes -or (Get-FileHash -LiteralPath $compressed).Hash.ToLowerInvariant() -ne $report.compressedSha256){throw 'Exchange compressed-image hash mismatch'}
 $destination=Join-Path $root ('artifacts\offline\exported-'+$record.exchangeId)
 if(Test-Path -LiteralPath $destination){throw 'New import directory required'}
 New-Item -ItemType Directory -Path $destination|Out-Null
 $copy=Join-Path $destination 'rootfs.ufs.gz'
 Copy-Item -LiteralPath $compressed -Destination $copy
 if((Get-FileHash -LiteralPath $copy).Hash.ToLowerInvariant() -ne $report.compressedSha256){throw 'Host copy readback mismatch'}
 $input=[IO.File]::Open($copy,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $gzip=[IO.Compression.GZipStream]::new($input,[IO.Compression.CompressionMode]::Decompress,$true)
 $digest=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
 try{
  $buffer=New-Object byte[] 1048576
  [long]$count=0
  while(($read=$gzip.Read($buffer,0,$buffer.Length)) -gt 0){$count+=$read;if($count -gt 4GB){throw 'Expanded image exceeds its verified size'};$digest.AppendData($buffer,0,$read)}
  $actual=([BitConverter]::ToString($digest.GetHashAndReset())).Replace('-','').ToLowerInvariant()
  if($count -ne $report.imageBytes -or $actual -ne $report.imageSha256){throw 'Independent host decompression verification failed'}
 }finally{$digest.Dispose();$gzip.Dispose();$input.Dispose()}
 $report|Add-Member -NotePropertyName hostDecompressionVerified -NotePropertyValue $true
 $report|Add-Member -NotePropertyName bootableInstallerCreated -NotePropertyValue $false
 $report|Add-Member -NotePropertyName relativeDirectory -NotePropertyValue ('artifacts\offline\exported-'+$record.exchangeId)
 $encoded=$report|ConvertTo-Json -Depth 5
 [IO.File]::WriteAllText((Join-Path $destination 'filesystem.json'),$encoded,[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\verified-filesystem.json'),$encoded,[Text.UTF8Encoding]::new($false))
}finally{
 if($accessAdded){Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber -AccessPath ($access+'\')}
 if($mounted){Dismount-VHD -Path $path}
}
@{status='verified';hostDecompressionVerified=$true;bootableInstallerCreated=$false;productionApproved=$false}|ConvertTo-Json -Compress
