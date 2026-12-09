# Captures only the named, powered-off LAB VHDX. Never opens physical disks.
[CmdletBinding()]
param([switch]$Apply,[ValidateSet('light','high')][string]$Profile='light')
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $Apply){[ordered]@{status='plan';vm='PfsenseLigth-Lab';profile=$Profile;requires='fresh filesystem provenance, sealed template and graceful shutdown';format='raw disk gzip, reconstructed from a new fixed VHD';reusedLabFilesystemAllowed=$false;physicalDiskAccess=$false}|ConvertTo-Json -Compress;return}
$result=$null
$captureId=[Guid]::NewGuid().ToString('N')
$dir=[IO.Path]::GetFullPath((Join-Path $root ('artifacts\offline\capture-'+$captureId)))
if(-not $dir.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $dir)){throw 'Invalid new capture directory'}
Import-Module Hyper-V -ErrorAction Stop
$vm=Get-VM -Name PfsenseLigth-Lab -ErrorAction Stop
$expected=Join-Path $root 'lab\vm\PfsenseLigth-Lab.vhdx'
$disks=@(Get-VMHardDiskDrive -VM $vm)
if($vm.State.ToString() -ne 'Off' -or $disks.Count -ne 1 -or $disks[0].Path -ne $expected -or $vm.ConfigurationLocation -ne (Join-Path $root 'lab\vm\PfsenseLigth-Lab')){throw 'Owned VM must be gracefully shut down with exactly its reviewed disk'}
$seal=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\sealed-template.json') -Raw|ConvertFrom-Json
if($seal.vmId -ne $vm.Id.ToString() -or $seal.identitiesPending -ne $true -or $seal.servicesStopped -ne $true -or $seal.profile -ne $Profile){throw 'A verified sealed template for this profile is required'}
if($seal.freshFilesystemVerified -ne $true -or $seal.sourceFreeBlocksCopied -ne $false -or $seal.factoryTreeSha256 -notmatch '^[a-f0-9]{64}$'){
 throw 'Raw capture of a reused laboratory filesystem is prohibited: deleting secrets does not remove their bytes from free blocks. Build and verify a fresh filesystem first.'
}
$vhd=Get-VHD -Path $expected -ErrorAction Stop
if($vhd.VhdFormat.ToString() -ne 'VHDX' -or $vhd.Size -ne 32GB -or $vhd.Attached -or $vhd.ParentPath){throw 'Unexpected source disk geometry, attachment or parent chain'}
New-Item -ItemType Directory -Path $dir|Out-Null
$fixed=Join-Path $dir 'source-fixed.vhd'
$gzip=Join-Path $dir 'disk.raw.gz'
Convert-VHD -Path $expected -DestinationPath $fixed -VHDType Fixed -ErrorAction Stop
$stream=[IO.File]::Open($fixed,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
 if($stream.Length -ne 32GB+512){throw 'Fixed VHD has unexpected size'}
 $footer=[byte[]]::new(512);$stream.Position=$stream.Length-512
 if($stream.Read($footer,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($footer,0,8) -ne 'conectix'){throw 'Invalid fixed VHD footer'}
 function UInt64BE([byte[]]$Bytes,[int]$Offset){$part=[byte[]]::new(8);[Array]::Copy($Bytes,$Offset,$part,0,8);if([BitConverter]::IsLittleEndian){[Array]::Reverse($part)};return [BitConverter]::ToUInt64($part,0)}
 function UInt32BE([byte[]]$Bytes,[int]$Offset){$part=[byte[]]::new(4);[Array]::Copy($Bytes,$Offset,$part,0,4);if([BitConverter]::IsLittleEndian){[Array]::Reverse($part)};return [BitConverter]::ToUInt32($part,0)}
 if((UInt64BE $footer 48) -ne 32GB -or (UInt32BE $footer 60) -ne 2){throw 'Not a fixed 32GiB VHD'}
 $expectedChecksum=UInt32BE $footer 64
 $sum=0L;for($i=0;$i -lt 512;$i++){if($i -lt 64 -or $i -ge 68){$sum+=$footer[$i]}}
 if(([uint32]::MaxValue-[uint32]$sum) -ne $expectedChecksum){throw 'VHD footer checksum mismatch'}
 $stream.Position=0
 $output=[IO.File]::Open($gzip,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 $zip=[IO.Compression.GZipStream]::new($output,[IO.Compression.CompressionLevel]::Optimal,$true)
 $hash=[Security.Cryptography.SHA256]::Create();$buffer=[byte[]]::new(1MB);$remaining=32GB
 try {
  while($remaining -gt 0){$n=$stream.Read($buffer,0,[int][Math]::Min($buffer.Length,$remaining));if($n -eq 0){throw 'Truncated fixed VHD'};$zip.Write($buffer,0,$n);$null=$hash.TransformBlock($buffer,0,$n,$null,0);$remaining-=$n}
  $null=$hash.TransformFinalBlock([byte[]]::new(0),0,0)
  $rawSha=[BitConverter]::ToString($hash.Hash).Replace('-','').ToLowerInvariant()
 } finally {$zip.Dispose();$output.Flush($true);$output.Dispose();$hash.Dispose()}
}finally{$stream.Dispose()}
# Independent decompression pass verifies the compressed stream and exact raw
# size, rather than assuming a successful compressor produced valid media.
$input=[IO.File]::OpenRead($gzip);$unzip=[IO.Compression.GZipStream]::new($input,[IO.Compression.CompressionMode]::Decompress)
$hash=[Security.Cryptography.SHA256]::Create();$total=0L
try {
 while(($n=$unzip.Read($buffer,0,$buffer.Length)) -gt 0){$total+=$n;if($total -gt 32GB){throw 'Expanded image exceeds expected size'};$null=$hash.TransformBlock($buffer,0,$n,$null,0)}
 $null=$hash.TransformFinalBlock([byte[]]::new(0),0,0)
 if($total -ne 32GB -or [BitConverter]::ToString($hash.Hash).Replace('-','').ToLowerInvariant() -ne $rawSha){throw 'Independent raw image verification failed'}
}finally{$hash.Dispose();$unzip.Dispose();$input.Dispose()}
$result=[ordered]@{schemaVersion=1;captureId=$captureId;profile=$Profile;vmId=$vm.Id.ToString();edition='pfSense CE';release='2.9.2';rawBytes=32GB;rawSha256=$rawSha;compressedBytes=(Get-Item -LiteralPath $gzip).Length;compressedSha256=(Get-FileHash -LiteralPath $gzip).Hash.ToLowerInvariant();sourceVhdxSha256=(Get-FileHash -LiteralPath $expected).Hash.ToLowerInvariant();sourceDiskIdentifier=$vhd.DiskIdentifier.ToString();relativeDirectory=$dir.Substring($root.Length+1);independentDecompressionVerified=$true;identitiesPending=$true;physicalDisksAccessed=$false}
[IO.File]::WriteAllText((Join-Path $dir 'capture.json'),($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\latest-capture.json'),($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
$result|ConvertTo-Json -Compress
