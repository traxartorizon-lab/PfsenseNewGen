# Public image hashes were inspected separately on the isolated guest console.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 $metadataProofPath=Join-Path $root 'artifacts\offline\guest-export-metadata-proof.json'
 if(Test-Path -LiteralPath $metadataProofPath){
  $proof=Get-Content -LiteralPath $metadataProofPath -Raw|ConvertFrom-Json
  $target=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\active-image-build.json') -Raw|ConvertFrom-Json
  if($proof.metadataSha256 -notmatch '^[a-f0-9]{64}$' -or $proof.buildId -ne $target.buildId -or $proof.productionApproved -ne $false){throw 'Pinned build and inspected metadata digest required'}
  $output=& (Join-Path $root 'offline\Read-FactoryExchange.ps1') -Apply -ExpectedFrameSha256 $ExpectedFrameSha256 -ExpectedMetadataSha256 $proof.metadataSha256 -ExpectedBuildId $proof.buildId
 }else{
 $proof=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\guest-filesystem-proof.json') -Raw|ConvertFrom-Json
 if($proof.imageSha256 -notmatch '^[a-f0-9]{64}$' -or $proof.compressedSha256 -notmatch '^[a-f0-9]{64}$' -or $proof.productionApproved -ne $false){throw 'Inspected image hashes required'}
 $output=& (Join-Path $root 'offline\Read-FactoryExchange.ps1') -Apply -ExpectedFrameSha256 $ExpectedFrameSha256 -ExpectedImageSha256 $proof.imageSha256 -ExpectedCompressedSha256 $proof.compressedSha256
 }
 $result=($output -join "`n")|ConvertFrom-Json
 if($result.status -ne 'verified' -or $result.hostDecompressionVerified -ne $true){throw 'Host import did not pass independent verification'}
}catch{$result=@{status='failed';message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'verified'){exit 1}
