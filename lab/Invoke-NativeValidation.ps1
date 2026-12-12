# One elevation for the fixed, owned-VM validation. No arbitrary guest input.
[CmdletBinding()]
param(
 [ValidateSet('RunNativePFChecks','RunExtendedPFChecks','RunNativeAuthChecks','RunValidationSuite','RunInstallerChecks','RunReleaseTrustChecks','RunSupervisorChecks','RunCollectorSourceChecks','RunCollectorAuthChecks','RunIndependentExpiryChecks')][string]$TestAction='RunNativePFChecks',
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 $swapId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Swap-NativeLabMedia.ps1') -RunId $swapId -Apply
 $swap=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$swapId+'.json')) -Raw|ConvertFrom-Json
 if($swap.status -ne 'swapped'){throw 'Verified media swap failed'}
 $testId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-NativeLabDemo.ps1') -RunId $testId -Action $TestAction -ExpectedFrameSha256 $ExpectedFrameSha256
 $test=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$testId+'.json')) -Raw|ConvertFrom-Json
 if($test.status -ne 'submitted'){throw 'Test submission failed; inspect the changed frame'}
 $waitSeconds=if($TestAction -in @('RunInstallerChecks','RunReleaseTrustChecks','RunSupervisorChecks')){10}else{55}
 Start-Sleep -Seconds $waitSeconds
 $captureId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -RunId $captureId -Action Snapshot
 $capture=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$captureId+'.json')) -Raw|ConvertFrom-Json
 if($capture.status -ne 'captured'){throw 'Result capture failed'}
 $result=@{status='captured';runId=$RunId;frameSha256=$capture.frameSha256;executionSuccessNotYetVerified=$true}
}catch{$result=@{status='failed';runId=$RunId;message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'captured'){exit 1}
