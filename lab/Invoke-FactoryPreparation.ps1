# One elevation, fixed source-reconstruction command, owned VM only.
[CmdletBinding()]
param(
 [ValidateSet('RunFactoryPreparation','RunFactoryAssembly','RunFactoryImage','RunFactoryPHPProbe','RunFactoryCryptoProbe','RunFactoryFilesystem','RunFactoryFilesystemResume','RunFactoryExport','RunFactoryExportBuild')][string]$Action='RunFactoryPreparation',
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab
 . (Join-Path $PSScriptRoot 'Assert-OwnedLabDisks.ps1')
 Assert-OwnedLabDisks -VM $vm -Root $root
 if($vm.State.ToString() -ne 'Running'){throw 'Unexpected laboratory VM state'}
 $adapters=@(Get-VMNetworkAdapter -VM $vm)
 if($adapters.Count -ne 2){throw 'Unexpected topology'}
 foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')){if(@($adapters|Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name).SwitchType.ToString() -ne 'Private'){throw 'Private laboratory networks required'}}
 $build=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-tools.json') -Raw|ConvertFrom-Json
 if($build.relativeDirectory -notmatch '^artifacts[\\/]offline[\\/]tools-[a-f0-9]{32}$' -or $build.isoSha256 -notmatch '^[a-f0-9]{64}$' -or $build.bootable -ne $false -or $build.productionApproved -ne $false){throw 'Invalid factory tools record'}
 $iso=Join-Path (Join-Path $root $build.relativeDirectory) 'factory-tools.iso'
 $item=Get-Item -LiteralPath $iso
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -ne 64MB -or (Get-FileHash -LiteralPath $iso).Hash.ToLowerInvariant() -ne $build.isoSha256){throw 'Factory tools media changed'}
 $dvd=@(Get-VMDvdDrive -VM $vm)
 if($dvd.Count -ne 1){throw 'Single owned DVD required'}
 $allowed=[IO.Path]::GetFullPath((Join-Path $root 'artifacts'))+'\'
 if(-not [string]::IsNullOrEmpty([string]$dvd[0].Path) -and (-not $dvd[0].Path.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase) -or $dvd[0].Path -notmatch '(pfsense-ligth-native-data|factory-tools)\.iso$')){throw 'Unexpected current DVD'}
 Set-VMDvdDrive -VMDvdDrive $dvd[0] -Path $null
 for($attempt=0;$attempt -lt 20;$attempt++){
  $current=@(Get-VMDvdDrive -VM $vm)
  if($current.Count -eq 1 -and [string]::IsNullOrEmpty([string]$current[0].Path)){break}
  Start-Sleep -Milliseconds 500
 }
 if($current.Count -ne 1 -or -not [string]::IsNullOrEmpty([string]$current[0].Path)){throw 'DVD ejection not confirmed'}
 Set-VMDvdDrive -VMDvdDrive $current[0] -Path $iso
 if(@(Get-VMDvdDrive -VM $vm)[0].Path -ne $iso){throw 'Factory DVD attachment not confirmed'}
 $actionId=[Guid]::NewGuid().ToString('N')
 if($Action -eq 'RunFactoryImage'){
  [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\active-image-build.json'),(@{buildId=$build.buildId;builderSha256=$build.builderSha256;firstbootSha256=$build.firstbootSha256;productionApproved=$false}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
 }
 & (Join-Path $PSScriptRoot 'Invoke-NativeLabDemo.ps1') -Action $Action -RunId $actionId -ExpectedFrameSha256 $ExpectedFrameSha256
 $actionResult=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$actionId+'.json')) -Raw|ConvertFrom-Json
 if($actionResult.status -ne 'submitted'){throw 'Preparation not submitted'}
 Start-Sleep -Seconds 55
 $captureId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -Action Snapshot -RunId $captureId
 $capture=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$captureId+'.json')) -Raw|ConvertFrom-Json
 if($capture.status -ne 'captured'){throw 'Capture failed'}
 $result=@{status='captured';sourceBuildId=$build.buildId;frameSha256=$capture.frameSha256;executionSuccessNotYetVerified=$true}
 if($Action -in @('RunFactoryImage','RunFactoryCryptoProbe','RunFactoryFilesystem','RunFactoryFilesystemResume','RunFactoryExport','RunFactoryExportBuild')){
  $watchId=[Guid]::NewGuid().ToString('N')
  [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\active-watch.txt'),$watchId)
  & (Join-Path $PSScriptRoot 'Watch-FactoryBuild.ps1') -RunId $watchId
  $result.watchId=$watchId
 }
}catch{$result=@{status='failed';message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'captured'){exit 1}
