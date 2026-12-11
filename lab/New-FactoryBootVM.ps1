# New VM and new regular VHD only. Both NICs remain disconnected.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[ValidateRange(1,4)][int]$Instance=1,[switch]$PauseForDiagnostics)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
$mounted=$false
try{
 Import-Module Hyper-V -ErrorAction Stop
 $name='PfsenseLigth-FactoryBoot'+$Instance
 if(Get-VM -Name $name -ErrorAction SilentlyContinue){throw 'New VM name required; existing VM will not be replaced'}
 $record=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-bootfixture.json') -Raw|ConvertFrom-Json
 if($record.schemaVersion -ne 1 -or $record.purpose -ne 'isolated_factory_boot_fixture' -or $record.relativeDirectory -notmatch '^artifacts[\\/]offline[\\/]bootfixture-[0-9]{1,12}$' -or $record.vhdSha256 -notmatch '^[a-f0-9]{64}$' -or $record.vhdBytes -ne (8GB+512) -or $record.virtualSizeBytes -ne 8GB -or $record.labOnly -ne $true -or $record.productionApproved -ne $false -or $record.bootVerified -ne $false -or $record.rootReadbackVerified -ne $true -or $record.isInstallerISO -ne $false){throw 'Verified laboratory boot fixture required'}
 $path=Join-Path (Join-Path $root $record.relativeDirectory) 'boot-disk.vhd'
 $item=Get-Item -LiteralPath $path
 $forbidden=[IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Compressed -bor [IO.FileAttributes]::Encrypted -bor [IO.FileAttributes]::SparseFile
 if(($item.Attributes -band $forbidden) -ne 0 -or $item.Length -ne $record.vhdBytes -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -ne $record.vhdSha256){throw 'Boot fixture file changed or has unsupported attributes'}
 $vhd=Get-VHD -Path $path
 if($vhd.Path -ne $path -or $vhd.Size -ne 8GB -or $vhd.VhdType.ToString() -ne 'Fixed' -or $vhd.VhdFormat.ToString() -ne 'VHD' -or $vhd.LogicalSectorSize -ne 512 -or $vhd.ParentPath -or $vhd.Attached -or $vhd.DiskIdentifier.ToString() -ne $record.vhdId){throw ('Native VHD validation failed: '+(@{size=$vhd.Size;type=$vhd.VhdType.ToString();format=$vhd.VhdFormat.ToString();logicalSectorSize=$vhd.LogicalSectorSize;parent=$vhd.ParentPath;attached=$vhd.Attached;diskIdentifier=$vhd.DiskIdentifier.ToString();expectedId=$record.vhdId}|ConvertTo-Json -Compress))}
 if(@(Get-VM|Get-VMHardDiskDrive|Where-Object Path -eq $path).Count){throw 'Boot fixture already belongs to a VM'}
 Mount-VHD -Path $path -ReadOnly -NoDriveLetter;$mounted=$true
 $disk=Get-VHD -Path $path|Get-Disk
 $binding=Get-VHD -DiskNumber $disk.Number
 $partitions=@(Get-Partition -DiskNumber $disk.Number)
 if($binding.Path -ne $path -or $binding.DiskIdentifier.ToString() -ne $record.vhdId -or $disk.Guid -ne ('{'+$record.diskGuid+'}') -or $disk.Size -ne 8GB -or -not $disk.IsReadOnly -or $disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle.ToString() -ne 'GPT' -or $partitions.Count -ne 2){throw 'Read-only native GPT validation failed'}
 $efi=@($partitions|Where-Object PartitionNumber -eq 1)
 $ufs=@($partitions|Where-Object PartitionNumber -eq 2)
 if($efi.Count -ne 1 -or $ufs.Count -ne 1 -or $efi[0].Guid -ne ('{'+$record.efiPartitionGuid+'}') -or $ufs[0].Guid -ne ('{'+$record.rootPartitionGuid+'}') -or $efi[0].GptType -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or $ufs[0].GptType -ne '{516e7cb6-6ecf-11d6-8ff8-00022d09712b}' -or $efi[0].Offset -ne 1MB -or $efi[0].Size -ne 2MB -or $ufs[0].Offset -ne 4MB -or $ufs[0].Size -ne 4GB){throw 'Native partition readback did not match the fixture layout'}
 Dismount-VHD -Path $path;$mounted=$false
 if((Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -ne $record.vhdSha256){throw 'Read-only native validation changed the file'}
 $configuration=Join-Path $root ('lab\vm\'+$name)
 if(Test-Path -LiteralPath $configuration){throw 'New VM configuration directory required'}
 if($PauseForDiagnostics){
  if($Instance -ne 3 -or $record.sourceTreeSha256 -ne 'e78b1eccb1ca04716296d4eaeb37f9c0d24c101104693693974d6e16dd553272'){throw 'Diagnostic boot restricted to the third fixture from the verified failing image'}
  $iso=Join-Path $root 'artifacts\offline\tools-fad755ef712049f1bb1c5ef16f0e0b1f\factory-tools.iso'
  if((Get-FileHash -LiteralPath $iso).Hash.ToLowerInvariant() -ne '832f63f459f50d44436cab6254e5a2fd1e75400b11b9a738309280993a9a4417'){throw 'Pinned diagnostic DVD required'}
 }
 New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -NoVHD -Path (Join-Path $root 'lab\vm')|Out-Null
 $vm=Get-VM -Name $name
 if($vm.ConfigurationLocation -ne $configuration){throw 'Unexpected new VM configuration path'}
 Set-VM -VM $vm -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Disabled
 Set-VMProcessor -VMName $name -Count 2
 Set-VMMemory -VMName $name -DynamicMemoryEnabled $false
 Get-VMNetworkAdapter -VM $vm|Remove-VMNetworkAdapter
 Add-VMNetworkAdapter -VMName $name -Name WAN_LAB
 Add-VMNetworkAdapter -VMName $name -Name LAN_LAB
 Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Path $path
 $disks=@(Get-VMHardDiskDrive -VM $vm)
 $nics=@(Get-VMNetworkAdapter -VM $vm)
 if($disks.Count -ne 1 -or $disks[0].Path -ne $path -or $nics.Count -ne 2 -or @($nics|Where-Object {-not [string]::IsNullOrEmpty($_.SwitchName)}).Count){throw 'Disconnected topology not verified'}
 Set-VMFirmware -VMName $name -EnableSecureBoot Off -FirstBootDevice $disks[0]
 if($PauseForDiagnostics){
  Add-VMDvdDrive -VM $vm -ControllerNumber 0 -ControllerLocation 1 -Path $iso
 }
 # The new guest will generate credentials. Restrict this one VHD before boot.
 $userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User
 $systemSid=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
 $vmSid=([Security.Principal.NTAccount]::new('NT VIRTUAL MACHINE',$vm.Id.ToString())).Translate([Security.Principal.SecurityIdentifier])
 $acl=[Security.AccessControl.FileSecurity]::new()
 $acl.SetOwner($userSid);$acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @($userSid,$systemSid,$vmSid)){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))}
 Set-Acl -LiteralPath $path -AclObject $acl
 $allowed=@($userSid.Value,$systemSid.Value,$vmSid.Value)
 $rules=@((Get-Acl -LiteralPath $path).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count -ne 3 -or @($rules|Where-Object {$_.IsInherited -or $_.IdentityReference.Value -notin $allowed -or $_.AccessControlType.ToString() -ne 'Allow'}).Count){throw 'Private boot-disk ACL not verified'}
 $boot=@{schemaVersion=1;vmId=$vm.Id.ToString();vmName=$name;configurationLocation=$configuration;diskPath=$path;sourceVhdSha256=$record.vhdSha256;sourceTreeSha256=$record.sourceTreeSha256;diskGuid=$record.diskGuid;disconnectedNICs=2;labOnly=$true;isInstallerISO=$false;productionApproved=$false;bootVerified=$false}
 $boot.diagnosticOnly=[bool]$PauseForDiagnostics
 [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\factory-boot-vm.json'),($boot|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
 Start-VM -VM $vm
 $result=@{status='started';vmId=$vm.Id.ToString();nativeVhdValidationPassed=$true;nativeGPTValidationPassed=$true;disconnectedNICs=2;bootVerified=$false;isInstallerISO=$false;productionApproved=$false}
 if($PauseForDiagnostics){
  Start-Sleep -Seconds 2
  Suspend-VM -Name $vm.Name
  $result.status='paused_for_diagnosis'
  $result.diagnosticOnly=$true
 }
 [IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
 if(-not $PauseForDiagnostics){
  $watchId=[guid]::NewGuid().ToString('N')
  [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\active-boot-watch.txt'),$watchId)
  & (Join-Path $PSScriptRoot 'Watch-FactoryBoot.ps1') -RunId $watchId
 }
}catch{$result=@{status='failed';message=$_.Exception.Message}}finally{if($mounted){Dismount-VHD -Path $path}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
if($result.status -notin @('started','paused_for_diagnosis')){exit 1}
