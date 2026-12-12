# Fixed diagnostic inputs for the explicitly identified, disconnected boot VM.
[CmdletBinding()]
param(
 [ValidateSet('Snapshot','StartPaused','DiscardPausedDiagnostic','AdvancePaused','BootSingleUser','BootLoader','LoaderSingleUser','RootShell','ProbeEmptyRequest','NoVLAN','AssignWAN','AssignLAN','SkipOptional','Confirm')][string]$Action='Snapshot',
 [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
 [Parameter(Mandatory=$true)][guid]$ExpectedVmId
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 if($Action -notin @('Snapshot','StartPaused') -and -not $ExpectedFrameSha256){throw 'Previously inspected console frame required'}
 Import-Module Hyper-V -ErrorAction Stop
 $record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\factory-boot-vm.json') -Raw|ConvertFrom-Json
 if($record.schemaVersion -ne 1 -or $record.vmId -ne $ExpectedVmId.ToString() -or $record.vmName -notmatch '^PfsenseLigth-FactoryBoot[1-6]$' -or $record.configurationLocation -ne (Join-Path $root ('lab\vm\'+$record.vmName)) -or $record.diskPath -notmatch ('^'+[regex]::Escape($root)+'[\\/]artifacts[\\/]offline[\\/]bootfixture-[0-9]{1,12}[\\/]boot-disk[.]vhd$') -or $record.labOnly -ne $true -or $record.productionApproved -ne $false){throw 'Owned disconnected boot-test VM required'}
 $vm=Get-VM -Name $record.vmName
 $disks=@(Get-VMHardDiskDrive -VM $vm);$nics=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Id.ToString() -ne $record.vmId -or $vm.ConfigurationLocation -ne $record.configurationLocation -or $disks.Count -ne 1 -or $disks[0].Path -ne $record.diskPath -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Boot VM ownership or disconnected topology changed'}
 if($Action -in @('StartPaused','ProbeEmptyRequest')){
  $toolsDirectory=Join-Path $root 'artifacts\offline\tools-fad755ef712049f1bb1c5ef16f0e0b1f'
  $iso=Join-Path $toolsDirectory 'factory-tools.iso'
  $manifestPath=Join-Path $toolsDirectory 'media\manifest.json'
  if((Get-FileHash -LiteralPath $iso).Hash.ToLowerInvariant() -ne '832f63f459f50d44436cab6254e5a2fd1e75400b11b9a738309280993a9a4417' -or (Get-FileHash -LiteralPath $manifestPath).Hash.ToLowerInvariant() -ne 'fc412ee369bc3d6146e993c317c2cfaa14ef0a18bbc8a8de58678b83138c7fe1'){throw 'Pinned diagnostic media required'}
  $manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
  $adapter=@($manifest.files|Where-Object path -eq 'source/offline/firstboot-native.php')
  if($adapter.Count -ne 1 -or $adapter[0].sha256 -notmatch '^[a-f0-9]{64}$'){throw 'Pinned PHP adapter required'}
  $dvd=@(Get-VMDvdDrive -VM $vm)
  if($Action -eq 'StartPaused' -and $vm.State.ToString() -eq 'Off' -and $dvd.Count -eq 0){Add-VMDvdDrive -VM $vm -ControllerNumber 0 -ControllerLocation 1 -Path $iso;$dvd=@(Get-VMDvdDrive -VM $vm)}
  if($dvd.Count -ne 1 -or $dvd[0].Path -ne $iso){throw 'Exact diagnostic DVD required'}
 }
 if($Action -eq 'StartPaused'){
  if($vm.State.ToString() -ne 'Off'){throw 'StartPaused requires the owned VM off'}
  Start-VM -VM $vm
  Start-Sleep -Seconds 2
  Suspend-VM -Name $vm.Name
  $vm=Get-VM -Name $vm.Name
 }
 if($vm.State.ToString() -notin @('Running','Paused')){throw 'Running or paused boot VM required'}
 $system=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_ComputerSystem -Filter ("Name='"+$vm.Id.ToString()+"'")
 $settings=@($system.GetRelated('Msvm_VirtualSystemSettingData')|Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized')
 if($settings.Count -ne 1){throw 'Unique realized boot VM setting required'}
 $service=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_VirtualSystemManagementService
 Add-Type -AssemblyName System.Drawing
 function Capture([string]$Path){
  $parameters=$service.GetMethodParameters('GetVirtualSystemThumbnailImage');$parameters.TargetSystem=$settings[0].Path.Path;$parameters.WidthPixels=1024;$parameters.HeightPixels=768
  $snapshot=$service.InvokeMethod('GetVirtualSystemThumbnailImage',$parameters,$null)
  $pixels=[byte[]]$snapshot.ImageData;$offset=$pixels.Length-(1024*768*2)
  if($snapshot.ReturnValue -ne 0 -or $offset -notin @(0,4)){throw 'Unexpected thumbnail layout'}
  $bitmap=[Drawing.Bitmap]::new(1024,768,[Drawing.Imaging.PixelFormat]::Format16bppRgb565)
  try{
   $bits=$bitmap.LockBits([Drawing.Rectangle]::new(0,0,1024,768),[Drawing.Imaging.ImageLockMode]::WriteOnly,[Drawing.Imaging.PixelFormat]::Format16bppRgb565)
   try{[Runtime.InteropServices.Marshal]::Copy($pixels,$offset,$bits.Scan0,(1024*768*2))}finally{$bitmap.UnlockBits($bits)}
   $bitmap.Save($Path,[Drawing.Imaging.ImageFormat]::Png)
  }finally{$bitmap.Dispose()}
  return (Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()
 }
 $before=Capture (Join-Path $root 'artifacts\offline\boot-menu-current.png')
 if($Action -notin @('Snapshot','StartPaused')){
  if($before -ne $ExpectedFrameSha256){throw 'Boot frame changed; inspect before retrying'}
  if($Action -eq 'DiscardPausedDiagnostic'){
   if($record.vmId -ne 'b9267425-5839-4721-ae09-9d3efed00402' -or $record.vmName -ne 'PfsenseLigth-FactoryBoot3' -or $record.diagnosticOnly -ne $true -or $vm.State.ToString() -ne 'Paused'){throw 'Only the explicitly paused third diagnostic fixture can be powered off'}
   Stop-VM -VM $vm -TurnOff -Force -Confirm:$false
   $result=@{status=(Get-VM -Name $vm.Name).State.ToString();vmId=$record.vmId;diagnosticOnly=$true;hardPowerOffUsed=$true;otherVMsModified=$false;bootVerified=$false;productionApproved=$false}
   [IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
   return
  }
  if($Action -in @('AdvancePaused','BootSingleUser','BootLoader','LoaderSingleUser','RootShell','ProbeEmptyRequest')){
   if($vm.State.ToString() -ne 'Paused'){throw 'Inspected paused frame required'}
   if($Action -ne 'BootLoader'){Resume-VM -Name $vm.Name}
  }
  $keyboards=@($system.GetRelated('Msvm_Keyboard'))
  if($keyboards.Count -ne 1){throw 'Unique guest keyboard required'}
  $answers=@{NoVLAN='n';AssignWAN='hn0';AssignLAN='hn1';SkipOptional='';Confirm='y';BootSingleUser='2';BootLoader='3';RootShell='';AdvancePaused=''}
  if($Action -eq 'LoaderSingleUser'){
   if($record.vmName -ne 'PfsenseLigth-FactoryBoot3' -or $record.diagnosticOnly -ne $true -or $record.sourceTreeSha256 -ne 'e78b1eccb1ca04716296d4eaeb37f9c0d24c101104693693974d6e16dd553272'){throw 'Loader diagnosis restricted to the third diagnostic fixture'}
   $answers[$Action]="unset init_script`nboot -s"
  }
  if($Action -eq 'ProbeEmptyRequest'){
   $body='set -eu; mount -u -w /; before=$(sha256 -q /conf/config.xml); m=$(mktemp -d /tmp/artex-bootprobe.XXXXXXXX); mount_cd9660 -o ro /dev/cd0 "$m"; trap "umount \"$m\" && rmdir \"$m\"" EXIT; [ "$(sha256 -q "$m/manifest.json")" = "fc412ee369bc3d6146e993c317c2cfaa14ef0a18bbc8a8de58678b83138c7fe1" ]; p="$m/source/offline/firstboot-native.php"; [ "$(sha256 -q "$p")" = "'+$adapter[0].sha256+'" ]; rc=0; /usr/local/bin/php -d display_errors=0 -d log_errors=0 "$p" </dev/null >/dev/null || rc=$?; [ "$(sha256 -q /conf/config.xml)" = "$before" ]; printf "FIRSTBOOT_EMPTY_REQUEST_EXIT %s CONFIGURATION_UNCHANGED\n" "$rc"'
   $answers[$Action]='/bin/sh -c '+[char]39+$body+[char]39
  }
  if($Action -eq 'AdvancePaused'){$characters=@()}else{$characters=$answers[$Action].ToCharArray()}
  foreach($character in $characters){
   $key=[int][char]$character
   if($key -eq 10){if($keyboards[0].TypeKey([uint32]0x0D).ReturnValue -ne 0){throw 'Fixed loader line not submitted'};continue}
   $shift=$false
   if($key -ge 97 -and $key -le 122){$key-=32}
   elseif($key -ge 65 -and $key -le 90){$shift=$true}
   elseif($key -ge 48 -and $key -le 57){}
   else{
    $punct=@{32=@(0x20,$false);34=@(0xDE,$true);36=@(0x34,$true);37=@(0x35,$true);38=@(0x37,$true);39=@(0xDE,$false);40=@(0x39,$true);41=@(0x30,$true);45=@(0xBD,$false);46=@(0xBE,$false);47=@(0xBF,$false);59=@(0xBA,$false);60=@(0xBC,$true);61=@(0xBB,$false);62=@(0xBE,$true);63=@(0xBF,$true);91=@(0xDB,$false);92=@(0xDC,$false);93=@(0xDD,$false);95=@(0xBD,$true);124=@(0xDC,$true)}
    if(-not $punct.ContainsKey($key)){throw 'Unsupported fixed diagnostic character'}
    $entry=$punct[$key];$key=$entry[0];$shift=$entry[1]
   }
   if($shift -and $keyboards[0].PressKey([uint32]0x10).ReturnValue -ne 0){throw 'Guest shift not confirmed'}
   try{if($keyboards[0].TypeKey([uint32]$key).ReturnValue -ne 0){throw 'Fixed guest key not confirmed'}}finally{if($shift){$null=$keyboards[0].ReleaseKey([uint32]0x10)}}
  }
  if($Action -notin @('AdvancePaused','BootLoader') -and $keyboards[0].TypeKey([uint32]0x0D).ReturnValue -ne 0){throw 'Guest answer not submitted'}
  if($Action -eq 'BootLoader'){Resume-VM -Name $vm.Name}
  if($Action -eq 'AdvancePaused'){Start-Sleep -Seconds 10}else{Start-Sleep -Seconds 2}
  if($Action -in @('AdvancePaused','BootSingleUser','BootLoader','LoaderSingleUser','RootShell','ProbeEmptyRequest')){Suspend-VM -Name $vm.Name}
 }
 $after=Capture (Join-Path $root 'artifacts\offline\boot-menu-screen.png')
 $result=@{status='captured';action=$Action;frameSha256=$after;disconnectedNICs=2;bootVerified=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;action=$Action}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'captured'){exit 1}
