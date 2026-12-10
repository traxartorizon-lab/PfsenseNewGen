# Fixed read-only inspections with a result frame in the same elevation.
[CmdletBinding()]
param(
 [ValidateSet('InspectOfflineSource','InspectOfflinePackages','InspectFactoryMetadata')][string]$Action='InspectOfflineSource',
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 $actionId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-NativeLabDemo.ps1') -Action $Action -RunId $actionId -ExpectedFrameSha256 $ExpectedFrameSha256
 $submitted=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$actionId+'.json')) -Raw|ConvertFrom-Json
 if($submitted.status -ne 'submitted'){throw 'Inspection not submitted'}
 Start-Sleep -Seconds 8
 $captureId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -Action Snapshot -RunId $captureId
 $capture=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$captureId+'.json')) -Raw|ConvertFrom-Json
 if($capture.status -ne 'captured'){throw 'Capture failed'}
 $result=@{status='captured';action=$Action;frameSha256=$capture.frameSha256;executionSuccessNotYetVerified=$true}
}catch{$result=@{status='failed';action=$Action;message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'captured'){exit 1}
