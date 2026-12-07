[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[switch]$Apply)
$ErrorActionPreference='Stop'
if (-not $Apply) { '{"status":"plan_only","action":"attach_verified_native_data_iso"}'; return }
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
try {
 $build=Get-Content -LiteralPath (Join-Path $root 'artifacts\native\latest-build.json') -Raw | ConvertFrom-Json
 if ($build.status -ne 'built' -or $build.testsFailed -ne 0 -or $build.relativeDirectory -notmatch '^artifacts[\\/]native[\\/][a-f0-9]{32}$') { throw 'Native build not approved.' }
 $image=Join-Path (Join-Path $root $build.relativeDirectory) 'pfsense-ligth-native-data.iso'
 if ((Get-Item -LiteralPath $image).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked media refused.' }
 if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant() -ne $build.isoSha256) { throw 'Native media checksum mismatch.' }
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab -ErrorAction Stop
 $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
 if ($vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $vm.Generation -ne 2 -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx')) { throw 'Unexpected VM ownership.' }
 $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
 if ($adapters.Count -ne 2) { throw 'Unexpected adapter count.' }
 foreach ($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')) { if (@($adapters | Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Private isolation required.' } }
 $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
 if ($dvd.Count -ne 1 -or -not [string]::IsNullOrEmpty([string]$dvd[0].Path)) { throw 'An empty DVD device is required.' }
 Set-VMDvdDrive -VMName $vm.Name -ControllerNumber $dvd[0].ControllerNumber -ControllerLocation $dvd[0].ControllerLocation -Path $image -ErrorAction Stop
 $current=@(Get-VMDvdDrive -VMName $vm.Name -ErrorAction Stop)
 if ($current.Count -ne 1 -or $current[0].Path -ne $image) { throw 'Media attachment not confirmed.' }
 $result=@{status='attached';runId=$RunId;bootable=$false;isoSha256=$build.isoSha256;agentSha256=$build.freebsdSha256;manifestSha256=$build.manifestSha256}
} catch { $result=@{status='failed';runId=$RunId;message=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'attached') { exit 1 }
