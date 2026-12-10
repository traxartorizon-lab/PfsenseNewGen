<# Uses the documented Hyper-V virtual keyboard and thumbnail APIs for this
FreeBSD guest only. It never injects desktop input or controls Windows prompts.
Each menu key requires the digest of the previously inspected guest frame. #>
[CmdletBinding()]
param(
 [ValidateSet('Snapshot','Status','PageDown','Enter','Tab','Up','Down','Escape','OpenShell')][string]$Action='Snapshot',
 [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$outputDirectory=Join-Path $projectRoot 'artifacts\lab-setup'
$resultPath=Join-Path $outputDirectory ($RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
if ($Action -ne 'Snapshot' -and [string]::IsNullOrEmpty($ExpectedFrameSha256)) { throw 'Menu input requires a previously inspected frame digest.' }
try {
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name 'PfsenseLigth-Lab' -ErrorAction Stop
 $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
 if ($vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx') -or $vm.State.ToString() -ne 'Running') { throw 'Unexpected guest ownership or state.' }
 $system=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_ComputerSystem -Filter ("Name='"+$vm.Id.ToString()+"'") -ErrorAction Stop
 $settings=@($system.GetRelated('Msvm_VirtualSystemSettingData') | Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized')
 if ($settings.Count -ne 1) { throw 'Current VM setting not unique.' }
 $service=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_VirtualSystemManagementService -ErrorAction Stop
 Add-Type -AssemblyName System.Drawing
 function Save-GuestFrame([string]$Path) {
  $parameters=$service.GetMethodParameters('GetVirtualSystemThumbnailImage')
  $parameters.TargetSystem=$settings[0].Path.Path
  $parameters.WidthPixels=1024
  $parameters.HeightPixels=768
  $snapshot=$service.InvokeMethod('GetVirtualSystemThumbnailImage',$parameters,$null)
  $pixels=[byte[]]$snapshot.ImageData
  $offset=$pixels.Length-(1024*768*2)
  if ($snapshot.ReturnValue -ne 0 -or $offset -notin @(0,4)) { throw 'Unexpected snapshot result or layout.' }
  $format=[Drawing.Imaging.PixelFormat]::Format16bppRgb565
  $bitmap=[Drawing.Bitmap]::new(1024,768,$format)
  try {
   $bits=$bitmap.LockBits([Drawing.Rectangle]::new(0,0,1024,768),[Drawing.Imaging.ImageLockMode]::WriteOnly,$format)
   try { [Runtime.InteropServices.Marshal]::Copy($pixels,$offset,$bits.Scan0,(1024*768*2)) } finally { $bitmap.UnlockBits($bits) }
   $bitmap.Save($Path,[Drawing.Imaging.ImageFormat]::Png)
  } finally { $bitmap.Dispose() }
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
 }
 $before=Save-GuestFrame (Join-Path $outputDirectory 'menu-current.png')
 if ($Action -ne 'Snapshot') {
  if ($before -ne $ExpectedFrameSha256) { throw 'Guest frame changed; inspect a fresh snapshot before retrying.' }
  $keyboards=@($system.GetRelated('Msvm_Keyboard'))
  if ($keyboards.Count -ne 1) { throw 'Guest keyboard not unique.' }
  $keys=@{PageDown=0x22;Enter=0x0D;Tab=0x09;Up=0x26;Down=0x28;Escape=0x1B}
  if ($Action -eq 'OpenShell') {
   $first=$keyboards[0].TypeKey([uint32]0x38)
   if ($first.ReturnValue -ne 0) { throw 'Guest menu selection not confirmed.' }
   $keyResult=$keyboards[0].TypeKey([uint32]0x0D)
  } elseif($Action -eq 'Status'){
   # FreeBSD tty status; Go's SIGINFO default is ignored, not terminating.
   if($keyboards[0].PressKey([uint32]0x11).ReturnValue -ne 0){throw 'Guest control key not confirmed'}
   try{$keyResult=$keyboards[0].TypeKey([uint32]0x54)}finally{$null=$keyboards[0].ReleaseKey([uint32]0x11)}
  } else { $keyResult=$keyboards[0].TypeKey([uint32]$keys[$Action]) }
  if ($keyResult.ReturnValue -ne 0) { throw 'Guest key was not confirmed; inspect a new snapshot.' }
  Start-Sleep -Milliseconds 1000
 }
 $after=Save-GuestFrame (Join-Path $outputDirectory 'menu-screen.png')
 $result=[ordered]@{status='captured';action=$Action;runId=$RunId;vm=$vm.Name;frameSha256=$after;screen='artifacts/lab-setup/menu-screen.png'}
} catch { $result=[ordered]@{status='failed';action=$Action;runId=$RunId;message=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 3),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'captured') { exit 1 }
