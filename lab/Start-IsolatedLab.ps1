[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [ValidateSet(4,8)][int]$StartupMemoryGiB=8,
    [switch]$BootInstalledSystem,
    [switch]$OpenConsole
)

$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultDirectory=Join-Path $projectRoot 'artifacts\lab-setup'
New-Item -ItemType Directory -Path $resultDirectory -Force | Out-Null
$resultPath=Join-Path $resultDirectory ($RunId + '.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
$bootMode=if ($BootInstalledSystem) { 'installed_disk' } else { 'installer_media' }
try {
    $administrator=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $administrator) { throw 'Administrative session required.' }
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Name 'PfsenseLigth-Lab' -ErrorAction Stop
    $expectedDisk=Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx'
    $expectedConfiguration=Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab'
    $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $switchNames=@('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')
    if ($vm.Generation -ne 2 -or $vm.ConfigurationLocation -ne $expectedConfiguration -or $disks.Count -ne 1 -or $disks[0].Path -ne $expectedDisk -or $adapters.Count -ne 2) { throw 'Unexpected laboratory ownership or topology.' }
    foreach ($name in $switchNames) {
        if ((Get-VMSwitch -Name $name -ErrorAction Stop).SwitchType.ToString() -ne 'Private' -or @($adapters | Where-Object SwitchName -eq $name).Count -ne 1) { throw 'Isolation requirement failed.' }
    }
    $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    if ($dvd.Count -ne 1) { throw 'Expected one laboratory DVD device.' }
    if ($BootInstalledSystem) {
        if (-not [string]::IsNullOrEmpty([string]$dvd[0].Path)) { throw 'Installed-system boot requires an empty DVD device.' }
    } else {
        $localIso=Join-Path $projectRoot 'artifacts\media\netgate-installer-v1.2-RELEASE-amd64.iso'
        if ($dvd[0].Path -ne $localIso -or (Get-FileHash -LiteralPath $localIso -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96') { throw 'Unexpected installer media.' }
    }
    if ($vm.State.ToString() -eq 'Off') {
        $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $startupBytes=[long]$StartupMemoryGiB * 1GB
        if ([long]$os.FreePhysicalMemory * 1KB -lt ($startupBytes + 2GB)) { throw 'Insufficient available host memory for requested guest and 2 GiB reserve.' }
        Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes $startupBytes -ErrorAction Stop
        if ($BootInstalledSystem) { Set-VMFirmware -VM $vm -FirstBootDevice $disks[0] -ErrorAction Stop }
        Start-VM -VM $vm -ErrorAction Stop
    } elseif ($vm.State.ToString() -ne 'Running') { throw 'Unexpected VM state; manual inspection required.' }
    $vm=Get-VM -Name $vm.Name -ErrorAction Stop
    if ($vm.State.ToString() -ne 'Running') { throw 'Guest did not start.' }
    if ($OpenConsole) {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\vmconnect.exe') -ArgumentList @('localhost',$vm.Name) -WindowStyle Normal | Out-Null
    }
    $memory=Get-VMMemory -VM $vm -ErrorAction Stop
    $result=[ordered]@{status='running';runId=$RunId;checkedAt=[DateTime]::UtcNow.ToString('o');vm=$vm.Name;state=$vm.State.ToString();memoryGiB=($memory.Startup/1GB);switchType='Private';uplink=$false;consoleRequested=[bool]$OpenConsole;bootMode=$bootMode;guestOperatingSystemVerified=$false}
} catch {
    $result=[ordered]@{status='failed';runId=$RunId;checkedAt=[DateTime]::UtcNow.ToString('o');message=$_.Exception.Message;bootMode=$bootMode;guestOperatingSystemVerified=$false}
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 3),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'running') { exit 1 }
