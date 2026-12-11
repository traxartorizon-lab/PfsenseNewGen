# Fixed interface-assignment answers for this disconnected boot-test VM only.
[CmdletBinding()]
param(
 [ValidateSet('Snapshot','NoVLAN','AssignWAN','AssignLAN','SkipOptional','Confirm')][string]$Action='Snapshot',
 [ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 if($Action -ne 'Snapshot' -and -not $ExpectedFrameSha256){throw 'Previously inspected console frame required'}
 Import-Module Hyper-V -ErrorAction Stop
 $record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\factory-boot-vm.json') -Raw|ConvertFrom-Json
 if($record.vmId -ne '6ebcdc05-a984-43d9-9676-c61b7d66f6a8' -or $record.vmName -ne 'PfsenseLigth-FactoryBoot1' -or $record.configurationLocation -ne (Join-Path $root 'lab\vm\PfsenseLigth-FactoryBoot1') -or $record.diskPath -ne (Join-Path $root 'artifacts\offline\bootfixture-362876434\boot-disk.vhd') -or $record.labOnly -ne $true -or $record.productionApproved -ne $false){throw 'Owned disconnected boot-test VM required'}
 $vm=Get-VM -Name $record.vmName
 $disks=@(Get-VMHardDiskDrive -VM $vm);$nics=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Id.ToString() -ne $record.vmId -or $vm.ConfigurationLocation -ne $record.configurationLocation -or $vm.State.ToString() -ne 'Running' -or $disks.Count -ne 1 -or $disks[0].Path -ne $record.diskPath -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Boot VM ownership or disconnected topology changed'}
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
 if($Action -ne 'Snapshot'){
  if($before -ne $ExpectedFrameSha256){throw 'Boot frame changed; inspect before retrying'}
  $keyboards=@($system.GetRelated('Msvm_Keyboard'))
  if($keyboards.Count -ne 1){throw 'Unique guest keyboard required'}
  $answers=@{NoVLAN='n';AssignWAN='hn0';AssignLAN='hn1';SkipOptional='';Confirm='y'}
  foreach($character in $answers[$Action].ToCharArray()){
   $key=[int][char]$character
   if($key -ge 97 -and $key -le 122){$key-=32}
   if($keyboards[0].TypeKey([uint32]$key).ReturnValue -ne 0){throw 'Fixed guest key not confirmed'}
  }
  if($keyboards[0].TypeKey([uint32]0x0D).ReturnValue -ne 0){throw 'Guest answer not submitted'}
  Start-Sleep -Seconds 2
 }
 $after=Capture (Join-Path $root 'artifacts\offline\boot-menu-screen.png')
 $result=@{status='captured';action=$Action;frameSha256=$after;disconnectedNICs=2;bootVerified=$false}
}catch{$result=@{status='failed';message=$_.Exception.Message;action=$Action}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'captured'){exit 1}
