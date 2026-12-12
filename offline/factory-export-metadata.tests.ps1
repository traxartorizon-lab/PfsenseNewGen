# Standalone pure file/metadata tests; no Hyper-V, mounting or guest operations.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FactoryExportMetadata.ps1')
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('factory-metadata-test-'+[guid]::NewGuid().ToString('N'))
$export=Join-Path $testRoot 'export'
$script:checks=0
$exchange='a'*32
$build='b'*32
$tree='c'*64
function Assert-True([bool]$Condition,[string]$Name){if(-not $Condition){throw ('FAILED: '+$Name)};$script:checks++}
function Assert-Rejected([scriptblock]$Action,[string]$Name){
 $rejected=$false
 try{& $Action|Out-Null}catch{$rejected=$true}
 Assert-True $rejected $Name
}
function Write-Report($Value){
 $json=$Value|ConvertTo-Json -Compress
 [IO.File]::WriteAllText((Join-Path $export 'filesystem.json'),$json,[Text.Encoding]::ASCII)
}
function Write-RawReport([string]$Json){[IO.File]::WriteAllText((Join-Path $export 'filesystem.json'),$Json,[Text.Encoding]::ASCII)}
function New-Fixture([int]$Version=2){
 if(Test-Path -LiteralPath $export){
  # This test creates only regular files and the known directory-case fixture.
  $child=Join-Path $export 'filesystem.mtree'
  if(Test-Path -LiteralPath $child -PathType Container){Remove-Item -LiteralPath $child -Force}
  Get-ChildItem -LiteralPath $export -Force|Remove-Item -Force
 }else{New-Item -ItemType Directory -Path $export|Out-Null}
 [IO.File]::WriteAllBytes((Join-Path $export 'rootfs.ufs.gz'),[byte[]](31,139,8,0,1,2,3,4))
 $value=[ordered]@{schemaVersion=$Version;exchangeId=$exchange;sourceBuildId=$build;treeSha256=$tree;imageSha256=('d'*64);imageBytes=[long]4294967296;compressedSha256=(Get-FileHash -LiteralPath (Join-Path $export 'rootfs.ufs.gz') -Algorithm SHA256).Hash.ToLowerInvariant();compressedBytes=8;readbackVerified=$true;labOnly=$true;productionApproved=$false}
 if($Version -eq 2){
  [IO.File]::WriteAllText((Join-Path $export 'filesystem.mtree'),"#mtree`n. type=dir`n",[Text.Encoding]::ASCII)
  $value.mtreeName='filesystem.mtree';$value.mtreeBytes=(Get-Item -LiteralPath (Join-Path $export 'filesystem.mtree')).Length;$value.mtreeSha256=(Get-FileHash -LiteralPath (Join-Path $export 'filesystem.mtree') -Algorithm SHA256).Hash.ToLowerInvariant()
 }
 Write-Report $value
 return $value
}
function Read-Report([switch]$NoPin){
 $arguments=@{Path=(Join-Path $export 'filesystem.json');ExpectedExchangeId=$exchange;ExpectedBuildId=$build;ExpectedTreeSha256=$tree}
 if(-not $NoPin){$arguments.ExpectedMetadataSha256=(Get-FileHash -LiteralPath $arguments.Path -Algorithm SHA256).Hash.ToLowerInvariant()}
 return Read-FactoryExportMetadata @arguments
}
try{
 New-Item -ItemType Directory -Path $testRoot|Out-Null
 $value=New-Fixture
 $report=Read-Report
 Assert-FactoryExportFiles -Directory $export -Report $report
 Assert-True ($report.schemaVersion -eq 2 -and @($report.PSObject.Properties).Count -eq 14) 'valid schema 2 retains exactly public fields'
 $report|Add-Member -NotePropertyName hostDecompressionVerified -NotePropertyValue $true
 $report|Add-Member -NotePropertyName bootableInstallerCreated -NotePropertyValue $false
 $report|Add-Member -NotePropertyName relativeDirectory -NotePropertyValue ('artifacts\offline\exported-'+$exchange)
 Assert-True (@($report.PSObject.Properties).Count -eq 17 -and -not $report.bootableInstallerCreated -and -not $report.productionApproved) 'host record has only the three established additions'
 Assert-Rejected {Read-Report -NoPin} 'schema 2 rejects raw-image digest mode without metadata pin'
 $value=New-Fixture 1
 $report=Read-Report -NoPin
 Assert-FactoryExportFiles -Directory $export -Report $report
 Assert-True ($report.schemaVersion -eq 1 -and @($report.PSObject.Properties).Count -eq 11) 'schema 1 keeps two-file lab-only compatibility'
 $value.labOnly=$false;Write-Report $value
 Assert-Rejected {Read-Report} 'schema 1 cannot disable lab-only'
 $value=New-Fixture
 $value.productionApproved=$true;Write-Report $value
 Assert-Rejected {Read-Report} 'production approval rejected'
 $value=New-Fixture
 $report=Read-Report
 Remove-Item -LiteralPath (Join-Path $export 'filesystem.mtree')
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'missing mtree rejected'
 $value=New-Fixture
 $report=Read-Report
 [IO.File]::WriteAllText((Join-Path $export 'extra.txt'),'extra')
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'extra export entry rejected'
 $value=New-Fixture
 $report=Read-Report
 [IO.File]::WriteAllText((Join-Path $export 'filesystem.mtree'),'changed same size!',[Text.Encoding]::ASCII)
 Assert-True ((Get-Item -LiteralPath (Join-Path $export 'filesystem.mtree')).Length -eq $report.mtreeBytes) 'hash fixture preserves mtree length'
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'mtree hash mismatch rejected'
 $value=New-Fixture
 $report=Read-Report
 [IO.File]::AppendAllText((Join-Path $export 'filesystem.mtree'),'extra')
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'mtree size mismatch rejected'
 $value=New-Fixture
 $report=Read-Report
 [IO.File]::WriteAllBytes((Join-Path $export 'rootfs.ufs.gz'),[byte[]](31,139,8,0,1,2,3,5))
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'compressed hash guard retained'
 $value=New-Fixture
 $value.mtreeName='../filesystem.mtree';Write-Report $value
 Assert-Rejected {Read-Report} 'mtree path traversal rejected'
 foreach($bad in @('Filesystem.mtree','/filesystem.mtree','C:/filesystem.mtree')){
  $value=New-Fixture;$value.mtreeName=$bad;Write-Report $value
  Assert-Rejected {Read-Report} ('noncanonical mtree path rejected: '+$bad)
 }
 foreach($bad in @(0,4194305)){
  $value=New-Fixture;$value.mtreeBytes=$bad;Write-Report $value
  Assert-Rejected {Read-Report} ('bounded mtree size: '+$bad)
 }
 $value=New-Fixture;$value.mtreeBytes=4194304;Write-Report $value
 Assert-True ((Read-Report).mtreeBytes -eq 4194304) 'mtree metadata allows exact 4 MiB maximum'
 $value=New-Fixture;$value.mtreeSha256='A'*64;Write-Report $value
 Assert-Rejected {Read-Report} 'uppercase mtree digest rejected'
 $value=New-Fixture;$value.Remove('mtreeSha256');Write-Report $value
 Assert-Rejected {Read-Report} 'required metadata property enforced'
 $value=New-Fixture;$value.unexpected='extension';Write-Report $value
 Assert-Rejected {Read-Report} 'unknown metadata property rejected'
 $value=New-Fixture
 $json=Get-Content -LiteralPath (Join-Path $export 'filesystem.json') -Raw
 Write-RawReport ($json -replace '"schemaVersion":2','"schemaVersion":2,"schemaVersion":2')
 Assert-Rejected {Read-Report} 'identical duplicate JSON key rejected before conversion'
 Write-RawReport ($json -replace '"schemaVersion":2','"schemaVersion":1,"schemaVersion":2')
 Assert-Rejected {Read-Report} 'conflicting duplicate JSON key rejected before conversion'
 Write-RawReport ($json -replace '"mtreeName"','"MtreeName"')
 Assert-Rejected {Read-Report} 'property casing enforced'
 Write-RawReport ($json -replace 'filesystem.mtree','filesystem\u002emtree')
 Assert-Rejected {Read-Report} 'JSON escapes rejected'
 Write-RawReport ($json -replace '"mtreeBytes":[0-9]+','"mtreeBytes":"18"')
 Assert-Rejected {Read-Report} 'integer string rejected'
 Write-RawReport ($json -replace '"mtreeBytes":[0-9]+','"mtreeBytes":18.0')
 Assert-Rejected {Read-Report} 'decimal integer representation rejected'
 Write-RawReport ($json -replace '"labOnly":true','"labOnly":"true"')
 Assert-Rejected {Read-Report} 'boolean string rejected'
 Write-RawReport ($json -replace '"mtreeBytes":[0-9]+','"mtreeBytes":1e1')
 Assert-Rejected {Read-Report} 'exponent integer representation rejected'
 Write-RawReport ('['+$json+']')
 Assert-Rejected {Read-Report} 'JSON array rejected'
 Write-RawReport ($json+' '+$json)
 Assert-Rejected {Read-Report} 'trailing second JSON object rejected'
 $value=New-Fixture
 $pinned=(Get-FileHash -LiteralPath (Join-Path $export 'filesystem.json') -Algorithm SHA256).Hash.ToLowerInvariant()
 [IO.File]::AppendAllText((Join-Path $export 'filesystem.json'),' ')
 Assert-Rejected {Read-FactoryExportMetadata -Path (Join-Path $export 'filesystem.json') -ExpectedExchangeId $exchange -ExpectedBuildId $build -ExpectedMetadataSha256 $pinned} 'independent metadata hash checks exact bytes'
 $value=New-Fixture
 [IO.File]::AppendAllText((Join-Path $export 'filesystem.json'),(' '*16384))
 Assert-Rejected {Read-Report} 'oversized metadata rejected'
 $value=New-Fixture
 $report=Read-Report
 Remove-Item -LiteralPath (Join-Path $export 'filesystem.mtree')
 New-Item -ItemType Directory -Path (Join-Path $export 'filesystem.mtree')|Out-Null
 Assert-Rejected {Assert-FactoryExportFiles -Directory $export -Report $report} 'mtree directory rejected'
 "Factory export metadata: $script:checks checks passed"
}finally{
 # The exact freshly generated directory must remain under the temp root.
 $absolute=[IO.Path]::GetFullPath($testRoot)
 $prefix=Join-Path ([IO.Path]::GetTempPath()) 'factory-metadata-test-'
 if(-not $absolute.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe test cleanup path'}
 if(Test-Path -LiteralPath $absolute){Remove-Item -LiteralPath $absolute -Recurse -Force}
}
