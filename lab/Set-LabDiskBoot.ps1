[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[switch]$Apply,[switch]$EjectInstaller)
$ErrorActionPreference='Stop'
if (-not $Apply) { '{"status":"plan_only","action":"prioritize_owned_virtual_disk","ejectionRequiresExplicitSwitch":true}'; return }
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $projectRoot ('artifacts\lab-setup\'+$RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
try {
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab -ErrorAction Stop
 $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
 $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
 if ($vm.Generation -ne 2 -or $vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx') -or $dvd.Count -ne 1) { throw 'Unexpected laboratory ownership or devices.' }
 Set-VMFirmware -VMName $vm.Name -FirstBootDevice $disks[0] -ErrorAction Stop
 # The live installer still reads its ISO. Eject only after booting the installed OS.
 if ($EjectInstaller) { Set-VMDvdDrive -VMName $vm.Name -ControllerNumber $dvd[0].ControllerNumber -ControllerLocation $dvd[0].ControllerLocation -Path $null -ErrorAction Stop }
 # Hyper-V may acknowledge the request before the DVD path is refreshed.
 for ($attempt=0; $attempt -lt 30; $attempt++) {
  $currentDvd=@(Get-VMDvdDrive -VMName $vm.Name -ErrorAction Stop)
  if (-not $EjectInstaller -or ($currentDvd.Count -eq 1 -and [string]::IsNullOrEmpty([string]$currentDvd[0].Path))) { break }
  Start-Sleep -Milliseconds 500
 }
 if ($currentDvd.Count -ne 1 -or ($EjectInstaller -and -not [string]::IsNullOrEmpty([string]$currentDvd[0].Path))) { throw 'Installer ejection not confirmed.' }
 $result=@{status='disk_boot_configured';runId=$RunId;installerEjected=[string]::IsNullOrEmpty([string]$currentDvd[0].Path);diskFirst=$true;guestRebooted=$false}
} catch { $result=@{status='failed';runId=$RunId;message=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'disk_boot_configured') { exit 1 }
