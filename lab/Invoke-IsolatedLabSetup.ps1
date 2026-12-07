[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$IsoPath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultDirectory = Join-Path $projectRoot 'artifacts\lab-setup'
$resultPath = Join-Path $resultDirectory ($RunId + '.json')
if (-not $resultPath.StartsWith($projectRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid result path.' }
New-Item -ItemType Directory -Path $resultDirectory -Force | Out-Null
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
try {
    & (Join-Path $PSScriptRoot 'New-IsolatedLab.ps1') -IsoPath $IsoPath -Apply | Out-Null
    $vm = Get-VM -Name 'PfsenseLigth-Lab' -ErrorAction Stop
    $adapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $expectedSwitches = @('PfsenseLigth-BuildWAN', 'PfsenseLigth-TestLAN')
    if ($vm.State.ToString() -ne 'Off' -or $vm.Generation -ne 2 -or $adapters.Count -ne 2) { throw 'Unexpected VM state.' }
    foreach ($switchName in $expectedSwitches) {
        $switch = Get-VMSwitch -Name $switchName -ErrorAction Stop
        if ($switch.SwitchType.ToString() -ne 'Private' -or @($adapters | Where-Object SwitchName -eq $switchName).Count -ne 1) { throw 'Unexpected network isolation.' }
    }
    $firmware = Get-VMFirmware -VM $vm -ErrorAction Stop
    $memory = Get-VMMemory -VM $vm -ErrorAction Stop
    $processor = Get-VMProcessor -VM $vm -ErrorAction Stop
    if ($firmware.SecureBoot.ToString() -ne 'Off' -or $memory.DynamicMemoryEnabled -or $memory.Startup -ne 8GB -or $processor.Count -ne 2) { throw 'Unexpected resource configuration.' }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    $dvd = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    $expectedDisk = Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx'
    if ($disks.Count -ne 1 -or $disks[0].Path -ne $expectedDisk -or $dvd.Count -ne 1 -or $dvd[0].Path -ne [IO.Path]::GetFullPath($IsoPath)) { throw 'Unexpected attached media.' }
    $disk = Get-VHD -Path $expectedDisk -ErrorAction Stop
    if ($disk.Size -ne 32GB) { throw 'Unexpected virtual disk capacity.' }
    $result = [ordered]@{
        status='created'; runId=$RunId; checkedAt=[DateTime]::UtcNow.ToString('o')
        vm=$vm.Name; state=$vm.State.ToString(); generation=$vm.Generation
        memoryGiB=($memory.Startup/1GB); processors=$processor.Count; diskGiB=($disk.Size/1GB)
        switchType='Private'; switches=$expectedSwitches; started=$false
        installerAttached=$true; operatingSystemInstalled=$false
    }
} catch {
    $result = [ordered]@{status='failed';runId=$RunId;checkedAt=[DateTime]::UtcNow.ToString('o');message=$_.Exception.Message}
}
$json = $result | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText($resultPath, $json, [Text.UTF8Encoding]::new($false))
if ($result.status -ne 'created') { exit 1 }
