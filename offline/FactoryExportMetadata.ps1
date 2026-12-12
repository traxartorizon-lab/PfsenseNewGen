# Pure host-side validation. Does not mount disks, operate VMs or accept an image.
function Read-FactoryExportMetadata {
 [CmdletBinding()]
 param(
  [Parameter(Mandatory=$true)][string]$Path,
  [Parameter(Mandatory=$true)][string]$ExpectedExchangeId,
  [Parameter(Mandatory=$true)][string]$ExpectedBuildId,
  [string]$ExpectedMetadataSha256,
  [string]$ExpectedTreeSha256
 )
 $info=Get-Item -LiteralPath $Path -ErrorAction Stop
 if($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $info.Length -lt 1 -or $info.Length -gt 16384){throw 'Bounded regular export metadata file required'}
 $bytes=[IO.File]::ReadAllBytes($info.FullName)
 if($bytes.Length -ne $info.Length -or $bytes.Length -gt 16384){throw 'Export metadata size changed'}
 $metadataMode=-not [string]::IsNullOrEmpty($ExpectedMetadataSha256)
 if($metadataMode){
  if($ExpectedMetadataSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid pinned metadata digest'}
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$actual=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
  if($actual -cne $ExpectedMetadataSha256){throw 'Export metadata differs from the digest inspected on the guest console'}
 }
 # Go exports a flat ASCII object with primitive values. Reject escapes and scan
 # every key before ConvertFrom-Json, which otherwise loses duplicate keys.
 foreach($b in $bytes){if(($b -lt 32 -and $b -notin @(9,10,13)) -or $b -gt 126 -or $b -eq 92){throw 'Export metadata must use unescaped ASCII JSON'}}
 $json=[Text.Encoding]::ASCII.GetString($bytes)
 $ws='[ \t\r\n]*'
 $pair='"(?<key>[A-Za-z][A-Za-z0-9]*)"'+$ws+':'+$ws+'(?<value>"[\x20-\x21\x23-\x5B\x5D-\x7E]*"|-?(?:0|[1-9][0-9]*)|true|false)'
 if(-not [regex]::IsMatch($json,'\A'+$ws+'\{'+$ws+'(?:'+$pair+'(?:'+$ws+','+$ws+$pair+')*)?'+$ws+'\}'+$ws+'\z')){throw 'Invalid flat export metadata JSON'}
 $tokens=New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
 foreach($match in [regex]::Matches($json,$pair)){
  $name=$match.Groups['key'].Value
  if($tokens.ContainsKey($name)){throw 'Duplicate export metadata property'}
  $tokens.Add($name,$match.Groups['value'].Value)
 }
 if(-not $tokens.ContainsKey('schemaVersion') -or $tokens['schemaVersion'] -cnotmatch '^[12]$'){throw 'Unsupported export metadata schema'}
 $version=[int]$tokens['schemaVersion']
 $required=@('schemaVersion','exchangeId','sourceBuildId','treeSha256','imageSha256','imageBytes','compressedSha256','compressedBytes','readbackVerified','labOnly','productionApproved')
 if($version -eq 2){$required+=@('mtreeName','mtreeBytes','mtreeSha256');if(-not $metadataMode){throw 'Schema 2 requires an independently pinned metadata digest'}}
 if($tokens.Count -ne $required.Count){throw 'Unexpected or missing export metadata properties'}
 foreach($name in $required){if(-not $tokens.ContainsKey($name)){throw 'Unexpected or missing export metadata properties'}}
 $report=ConvertFrom-Json -InputObject $json -ErrorAction Stop
 $strings=@('exchangeId','sourceBuildId','treeSha256','imageSha256','compressedSha256')
 $integers=@('schemaVersion','imageBytes','compressedBytes')
 if($version -eq 2){$strings+=@('mtreeName','mtreeSha256');$integers+='mtreeBytes'}
 foreach($name in $strings){if($report.$name -isnot [string]){throw 'Invalid export metadata string type'}}
 foreach($name in $integers){if($report.$name -isnot [int] -and $report.$name -isnot [long]){throw 'Invalid export metadata integer type'}}
 foreach($name in @('readbackVerified','labOnly','productionApproved')){if($report.$name -isnot [bool]){throw 'Invalid export metadata boolean type'}}
 if($ExpectedExchangeId -cnotmatch '^[a-f0-9]{32}$' -or $ExpectedBuildId -cnotmatch '^[a-f0-9]{32}$' -or $report.exchangeId -cne $ExpectedExchangeId -or $report.sourceBuildId -cne $ExpectedBuildId -or $report.treeSha256 -cnotmatch '^[a-f0-9]{64}$' -or $report.imageSha256 -cnotmatch '^[a-f0-9]{64}$' -or $report.compressedSha256 -cnotmatch '^[a-f0-9]{64}$' -or $report.imageBytes -ne 4GB -or $report.compressedBytes -lt 1 -or $report.compressedBytes -ge 4GB -or -not $report.readbackVerified -or -not $report.labOnly -or $report.productionApproved){throw 'Export does not match the pinned verified factory build'}
 if(-not $metadataMode -and ($ExpectedTreeSha256 -cnotmatch '^[a-f0-9]{64}$' -or $report.treeSha256 -cne $ExpectedTreeSha256)){throw 'Export tree differs from the assembled factory build'}
 if($version -eq 2 -and ($report.mtreeName -cne 'filesystem.mtree' -or $report.mtreeBytes -lt 1 -or $report.mtreeBytes -gt 4MB -or $report.mtreeSha256 -cnotmatch '^[a-f0-9]{64}$')){throw 'Invalid authenticated mtree metadata'}
 return $report
}

function Assert-FactoryExportFiles {
 [CmdletBinding()]
 param([Parameter(Mandatory=$true)][string]$Directory,[Parameter(Mandatory=$true)]$Report)
 $directoryInfo=Get-Item -LiteralPath $Directory -ErrorAction Stop
 if(-not $directoryInfo.PSIsContainer -or ($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Regular export directory required'}
 $names=@('filesystem.json','rootfs.ufs.gz')
 if($Report.schemaVersion -eq 2){$names+='filesystem.mtree'}elseif($Report.schemaVersion -ne 1){throw 'Unsupported export metadata schema'}
 $entries=@(Get-ChildItem -LiteralPath $Directory -Force -ErrorAction Stop)
 if($entries.Count -ne $names.Count -or @($entries|Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $names -cnotcontains $_.Name}).Count){throw 'Unexpected export entries'}
 $compressed=Get-Item -LiteralPath (Join-Path $Directory 'rootfs.ufs.gz') -ErrorAction Stop
 if($compressed.Length -ne $Report.compressedBytes -or (Get-FileHash -LiteralPath $compressed.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Report.compressedSha256){throw 'Exchange compressed-image hash mismatch'}
 if($Report.schemaVersion -eq 2){
  $mtree=Get-Item -LiteralPath (Join-Path $Directory 'filesystem.mtree') -ErrorAction Stop
  if($mtree.Length -ne $Report.mtreeBytes -or (Get-FileHash -LiteralPath $mtree.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Report.mtreeSha256){throw 'Exchange mtree size or hash mismatch'}
 }
}
