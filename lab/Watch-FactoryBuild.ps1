# Bounded read-only console monitoring; no guest input or network listener.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$directory=Join-Path $root ('artifacts\offline\watch-'+$RunId)
if(Test-Path -LiteralPath $directory){throw 'New watcher directory required'}
New-Item -ItemType Directory -Path $directory|Out-Null
Import-Module Hyper-V
if((Get-VM -Name PfsenseLigth-Lab).Id.ToString() -ne '4a72e797-ec6a-4408-88e3-6937bb6fca3a'){throw 'Owned VM required'}
$last=''
try{
 for($index=0;$index -lt 60;$index++){
  if(Test-Path -LiteralPath (Join-Path $directory 'stop')){break}
  $captureId=[Guid]::NewGuid().ToString('N')
  & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -Action Snapshot -RunId $captureId
  $capture=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$captureId+'.json')) -Raw|ConvertFrom-Json
  if($capture.status -ne 'captured'){throw 'Read-only capture failed'}
  if($capture.frameSha256 -ne $last){Copy-Item -LiteralPath (Join-Path $root 'artifacts\lab-setup\menu-screen.png') -Destination (Join-Path $directory ($index.ToString('D2')+'.png'));$last=$capture.frameSha256}
  [IO.File]::WriteAllText((Join-Path $directory 'status.json'),(@{status='watching';capture=$index;frameSha256=$last}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
  Start-Sleep -Seconds 15
 }
 $result=@{status='finished';lastFrameSha256=$last;guestInputSent=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;guestInputSent=$false}}
[IO.File]::WriteAllText((Join-Path $directory 'result.json'),($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
