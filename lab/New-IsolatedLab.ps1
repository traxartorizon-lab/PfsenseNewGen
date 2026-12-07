[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$IsoPath,
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$vmName = 'PfsenseLigth-Lab'
$labRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'vm'))
if (-not $labRoot.StartsWith($projectRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Lab path outside project.'
}
$iso = Get-Item -LiteralPath $IsoPath
if ($iso.PSIsContainer -or $iso.Extension -ine '.iso') { throw 'Expected an ISO file.' }
if ($Apply -and $iso.FullName.StartsWith('\\', [StringComparison]::Ordinal)) {
    throw 'Apply requires a verified local ISO copy; UNC media access by the Hyper-V service is not assumed.'
}
# Bind this laboratory to the reviewed media, rather than trusting its filename.
$expectedIsoSha256 = 'f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96'
$actualIsoSha256 = (Get-FileHash -LiteralPath $iso.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualIsoSha256 -ne $expectedIsoSha256) { throw 'ISO differs from reviewed media.' }
$switchNames = @('PfsenseLigth-BuildWAN', 'PfsenseLigth-TestLAN')
$plan = [ordered]@{
    vm = $vmName; generation = 2; processors = 2; memoryGiB = 8; diskGiB = 32
    secureBoot = 'Off (pfSense requirement)'; switches = $switchNames
    switchType = 'Private'; uplink = $false; nat = $false; start = $false
    internetInstallationPossible = $false; mode = $(if ($Apply) { 'apply' } else { 'plan_only' })
}
if (-not $Apply) { $plan | ConvertTo-Json -Depth 3; return }
$administrator = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $administrator) { throw 'Run in an elevated PowerShell after enabling Hyper-V.' }
Import-Module Hyper-V -ErrorAction Stop
$vmService = Get-Service -Name vmms -ErrorAction Stop
if ($vmService.Status -ne 'Running') { throw 'Hyper-V VMMS must be running; no changes made.' }
# Enumerate successfully before treating a reserved name as available. Access or
# service failures must abort rather than masquerade as an absent resource.
$existingVMs = @(Get-VM -ErrorAction Stop)
$existingSwitches = @(Get-VMSwitch -ErrorAction Stop)
if ($existingVMs.Name -contains $vmName) { throw 'VM already exists; no changes made.' }
if (Test-Path -LiteralPath $labRoot) { throw 'Lab destination already exists; inspect it before retrying.' }
foreach ($switchName in $switchNames) {
    if ($existingSwitches.Name -contains $switchName) { throw 'A reserved switch name already exists; no changes made.' }
}
# No deletion or automatic rollback: failures leave named resources for review.
New-Item -ItemType Directory -Path $labRoot | Out-Null
foreach ($switchName in $switchNames) { New-VMSwitch -Name $switchName -SwitchType Private | Out-Null }
$disk = Join-Path $labRoot 'PfsenseLigth-Lab.vhdx'
New-VM -Name $vmName -Generation 2 -MemoryStartupBytes 8GB -NewVHDPath $disk -NewVHDSizeBytes 32GB -Path $labRoot -SwitchName $switchNames[0] | Out-Null
Set-VM -Name $vmName -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Disabled
Set-VMProcessor -VMName $vmName -Count 2
Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $false
Set-VMFirmware -VMName $vmName -EnableSecureBoot Off
Add-VMNetworkAdapter -VMName $vmName -Name 'TestLAN' -SwitchName $switchNames[1]
$dvd = Add-VMDvdDrive -VMName $vmName -Path $iso.FullName -Passthru
Set-VMFirmware -VMName $vmName -FirstBootDevice $dvd
$plan | ConvertTo-Json -Depth 3
