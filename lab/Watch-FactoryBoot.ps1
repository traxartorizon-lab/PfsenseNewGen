# Read-only thumbnails of the separately recorded boot VM. No guest input.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$directory=Join-Path $root ('artifacts\offline\boot-watch-'+$RunId)
if(Test-Path -LiteralPath $directory){throw 'New boot watcher directory required'}
New-Item -ItemType Directory -Path $directory|Out-Null
Import-Module Hyper-V -ErrorAction Stop
Add-Type -AssemblyName System.Drawing
$record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\factory-boot-vm.json') -Raw|ConvertFrom-Json
if($record.schemaVersion -ne 1 -or $record.vmName -notmatch '^PfsenseLigth-FactoryBoot[1-4]$' -or $record.configurationLocation -ne (Join-Path $root ('lab\vm\'+$record.vmName)) -or $record.diskPath -notmatch ('^'+[regex]::Escape($root)+'[\\/]artifacts[\\/]offline[\\/]bootfixture-[0-9]{1,12}[\\/]boot-disk[.]vhd$') -or $record.labOnly -ne $true -or $record.productionApproved -ne $false){throw 'Recorded isolated boot VM required'}
$last=''
try{
 for($index=0;$index -lt 45;$index++){
  if(Test-Path -LiteralPath (Join-Path $directory 'stop')){break}
  $vm=Get-VM -Name $record.vmName
  $disks=@(Get-VMHardDiskDrive -VM $vm)
  $nics=@(Get-VMNetworkAdapter -VM $vm)
  if($vm.Id.ToString() -ne $record.vmId -or $vm.ConfigurationLocation -ne $record.configurationLocation -or $disks.Count -ne 1 -or $disks[0].Path -ne $record.diskPath -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Boot VM identity or disconnected topology changed'}
  if($vm.State.ToString() -ne 'Running'){throw ('Boot VM state: '+$vm.State)}
  $system=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_ComputerSystem -Filter ("Name='"+$vm.Id.ToString()+"'")
  $settings=@($system.GetRelated('Msvm_VirtualSystemSettingData')|Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized')
  if($settings.Count -ne 1){throw 'Unique realized boot VM setting required'}
  $service=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_VirtualSystemManagementService
  $parameters=$service.GetMethodParameters('GetVirtualSystemThumbnailImage')
  $parameters.TargetSystem=$settings[0].Path.Path;$parameters.WidthPixels=1024;$parameters.HeightPixels=768
  $snapshot=$service.InvokeMethod('GetVirtualSystemThumbnailImage',$parameters,$null)
  $pixels=[byte[]]$snapshot.ImageData;$offset=$pixels.Length-(1024*768*2)
  if($snapshot.ReturnValue -ne 0 -or $offset -notin @(0,4)){throw 'Unexpected boot thumbnail layout'}
  $bitmap=[Drawing.Bitmap]::new(1024,768,[Drawing.Imaging.PixelFormat]::Format16bppRgb565)
  $path=Join-Path $directory 'latest.png'
  try{
   $bits=$bitmap.LockBits([Drawing.Rectangle]::new(0,0,1024,768),[Drawing.Imaging.ImageLockMode]::WriteOnly,[Drawing.Imaging.PixelFormat]::Format16bppRgb565)
   try{[Runtime.InteropServices.Marshal]::Copy($pixels,$offset,$bits.Scan0,(1024*768*2))}finally{$bitmap.UnlockBits($bits)}
   $bitmap.Save($path,[Drawing.Imaging.ImageFormat]::Png)
  }finally{$bitmap.Dispose()}
  $hash=(Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
  if($hash -ne $last){Copy-Item -LiteralPath $path -Destination (Join-Path $directory ($index.ToString('D2')+'.png'));$last=$hash}
  [IO.File]::WriteAllText((Join-Path $directory 'status.json'),(@{status='watching';capture=$index;frameSha256=$hash;guestInputSent=$false;disconnectedNICs=2}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
  Start-Sleep -Seconds 10
 }
 $result=@{status='finished';lastFrameSha256=$last;guestInputSent=$false;bootVerified=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;guestInputSent=$false;bootVerified=$false}}
[IO.File]::WriteAllText((Join-Path $directory 'result.json'),($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
