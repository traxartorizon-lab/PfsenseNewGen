[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[switch]$Apply)
$ErrorActionPreference='Stop'
if(-not $Apply){'{"status":"plan_only","action":"swap_owned_native_data_media"}';return}
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used.'}
try {
 $ejectId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Set-LabDiskBoot.ps1') -RunId $ejectId -Apply -EjectInstaller
 $eject=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$ejectId+'.json')) -Raw|ConvertFrom-Json
 if($eject.status -ne 'disk_boot_configured' -or -not $eject.installerEjected){throw 'Media ejection not confirmed.'}
 $attachId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Attach-NativeLabMedia.ps1') -RunId $attachId -Apply
 $attach=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$attachId+'.json')) -Raw|ConvertFrom-Json
 if($attach.status -ne 'attached'){throw 'New media attachment not confirmed.'}
 $result=@{status='swapped';runId=$RunId;isoSha256=$attach.isoSha256;guestRebooted=$false}
} catch {$result=@{status='failed';runId=$RunId;message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'swapped'){exit 1}
