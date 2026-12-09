# Read-only extraction of the verified installer's El Torito EFI FAT image.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$source=Join-Path $root 'artifacts\media\netgate-installer-v1.2-RELEASE-amd64.iso'
$dir=Join-Path $root ('artifacts\offline\boot-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$stream=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
 $sha=[Security.Cryptography.SHA256]::Create()
 try{$sourceHash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
 if($sourceHash -ne 'f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96'){throw 'Unexpected original installer'}
 function Read-At([long]$Offset,[int]$Count){
  if($Offset -lt 0 -or $Count -le 0 -or $Offset+$Count -gt $stream.Length){throw 'ISO extent outside file'}
  $buffer=[byte[]]::new($Count);$stream.Position=$Offset;$read=0
  while($read -lt $Count){$n=$stream.Read($buffer,$read,$Count-$read);if($n -eq 0){throw 'Truncated ISO'};$read+=$n}
  return ,$buffer
 }
 $catalog=0L
 for($sector=16;$sector -lt 64;$sector++){
  $block=Read-At ($sector*2048L) 2048
  if([Text.Encoding]::ASCII.GetString($block,1,5) -ne 'CD001'){throw 'Invalid ISO descriptor'}
  if($block[0] -eq 0 -and [Text.Encoding]::ASCII.GetString($block,7,23) -eq 'EL TORITO SPECIFICATION'){$catalog=[BitConverter]::ToUInt32($block,71);break}
  if($block[0] -eq 255){break}
 }
 if($catalog -eq 0){throw 'El Torito catalogue missing'}
 $entries=Read-At ($catalog*2048L) 2048
 if($entries[0] -ne 1 -or $entries[30] -ne 0x55 -or $entries[31] -ne 0xaa){throw 'Invalid catalogue validation entry'}
 $sum=0;for($i=0;$i -lt 32;$i+=2){$sum=($sum+[BitConverter]::ToUInt16($entries,$i)) -band 65535}
 if($sum -ne 0){throw 'Invalid catalogue checksum'}
 $platform=[int]$entries[1];$efiLba=0L
 for($offset=32;$offset+32 -le $entries.Length;$offset+=32){
  $kind=$entries[$offset]
  if($kind -in 0x90,0x91){$platform=[int]$entries[$offset+1];continue}
  if($kind -eq 0x88 -and $platform -eq 0xef){$efiLba=[BitConverter]::ToUInt32($entries,$offset+8);break}
 }
 if($efiLba -eq 0){throw 'EFI boot entry missing'}
 $fat=Read-At ($efiLba*2048L) 512
 if($fat[510] -ne 0x55 -or $fat[511] -ne 0xaa){throw 'Invalid FAT boot signature'}
 $bytesPerSector=[BitConverter]::ToUInt16($fat,11)
 $total=[BitConverter]::ToUInt16($fat,19)
 if($total -eq 0){$total=[BitConverter]::ToUInt32($fat,32)}
 $length=[long]$bytesPerSector*$total
 if($bytesPerSector -notin 512,1024,2048,4096 -or $length -lt 32768 -or $length -gt 64MB){throw 'Unexpected EFI FAT geometry'}
 $data=Read-At ($efiLba*2048L) ([int]$length)
 $target=Join-Path $dir 'efi.img'
 $output=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$output.Write($data,0,$data.Length);$output.Flush($true)}finally{$output.Dispose()}
 $record=[ordered]@{schemaVersion=1;sourceSha256=$sourceHash;sourceIsoSector=$efiLba;bytes=$length;efiSha256=(Get-FileHash -LiteralPath $target).Hash.ToLowerInvariant();relativeDirectory=[IO.Path]::GetRelativePath($root,$dir)}
 [IO.File]::WriteAllText((Join-Path $dir 'verification.json'),($record|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
 $record|ConvertTo-Json -Compress
}finally{$stream.Dispose()}
