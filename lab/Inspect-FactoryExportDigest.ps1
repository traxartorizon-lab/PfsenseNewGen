# Read-only diagnostic. Does not edit proofs, import images or accept a digest.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'New diagnostic ID required'}
$mounted=$false;$accessAdded=$false
try{
 Import-Module Hyper-V -ErrorAction Stop
 $record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-exchange.json') -Raw|ConvertFrom-Json
 if($record.exchangeId -ne 'b4473800d3434a4e8044f2ad51a04e82' -or $record.relativeDirectory -cne 'artifacts\offline\exchange-b4473800d3434a4e8044f2ad51a04e82' -or $record.diskIdentifier -ne '9EFACF07-E6C4-4A62-BC8C-C94A056E8288' -or $record.productionApproved -ne $false){throw 'Exact detached exchange required'}
 $directory=Join-Path $root $record.relativeDirectory
 $path=Join-Path $directory 'factory-exchange.vhdx'
 $item=Get-Item -LiteralPath $path
 $vhd=Get-VHD -Path $path
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $vhd.Path -ne $path -or $vhd.Size -ne 8GB -or $vhd.ParentPath -or $vhd.Attached -or $vhd.DiskIdentifier.ToString() -ne $record.diskIdentifier -or @(Get-VM|Get-VMHardDiskDrive|Where-Object Path -eq $path).Count){throw 'Detached VHDX identity not proven'}
 Mount-VHD -Path $path -ReadOnly -NoDriveLetter;$mounted=$true
 $disk=Get-VHD -Path $path|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 $partition=Get-Partition -DiskNumber $disk.Number -PartitionNumber 2
 if($binding.Path -ne $path -or $binding.DiskIdentifier.ToString() -ne $record.diskIdentifier -or -not $disk.IsReadOnly -or $disk.IsBoot -or $disk.IsSystem -or $disk.Size -ne 8GB -or $disk.Guid -ne '{837c6c72-6cf3-4b0d-ad7e-9bc16489949e}' -or $partition.Guid -ne '{4af82ceb-dc3e-4f52-a5ef-997e0bb225df}'){throw 'Read-only volume identity not proven'}
 $access=Join-Path $directory 'volume'
 Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber 2 -AccessPath ($access+'\');$accessAdded=$true
 $metadata=Join-Path $access 'export-b4473800d3434a4e8044f2ad51a04e82\filesystem.json'
 $info=Get-Item -LiteralPath $metadata
 if($info.PSIsContainer -or $info.Length -lt 1 -or $info.Length -gt 16384 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Bounded regular metadata file required'}
 $public=Get-Content -LiteralPath $metadata -Raw|ConvertFrom-Json
 if($public.sourceBuildId -notmatch '^[a-f0-9]{32}$'){throw 'Invalid public build identifier'}
 $result=@{status='inspected';metadataSha256=(Get-FileHash -LiteralPath $metadata).Hash.ToLowerInvariant();sourceBuildId=$public.sourceBuildId;volumeReadOnly=$true;proofModified=$false;imageImported=$false;imageAccepted=$false;productionApproved=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;proofModified=$false;imageImported=$false}}finally{
 if($accessAdded){Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber 2 -AccessPath ($access+'\')}
 if($mounted){Dismount-VHD -Path $path}
}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
