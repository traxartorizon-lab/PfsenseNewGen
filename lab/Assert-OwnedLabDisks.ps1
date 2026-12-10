# Only the original laboratory disk and an explicitly recorded exchange VHDX.
function Assert-OwnedLabDisks {
 [CmdletBinding()]
 param([Parameter(Mandatory=$true)]$VM,[Parameter(Mandatory=$true)][string]$Root)
 if($VM.Id.ToString() -ne '4a72e797-ec6a-4408-88e3-6937bb6fca3a' -or $VM.ConfigurationLocation -ne (Join-Path $Root 'lab\vm\PfsenseLigth-Lab')){throw 'Unexpected laboratory VM ownership'}
 $disks=@(Get-VMHardDiskDrive -VM $VM -ErrorAction Stop)
 $original=Join-Path $Root 'lab\vm\PfsenseLigth-Lab.vhdx'
 if(@($disks|Where-Object Path -eq $original).Count -ne 1 -or $disks.Count -notin @(1,2)){throw 'Unexpected laboratory disks'}
 if($disks.Count -eq 1){return}
 $recordPath=Join-Path $Root 'artifacts\offline\latest-exchange.json'
 $item=Get-Item -LiteralPath $recordPath -ErrorAction Stop
 if($item.Length -gt 16384 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Invalid exchange record'}
 $record=Get-Content -LiteralPath $recordPath -Raw|ConvertFrom-Json
 if($record.schemaVersion -ne 1 -or $record.purpose -ne 'factory_artifact_exchange' -or $record.exchangeId -notmatch '^[a-f0-9]{32}$' -or $record.relativeDirectory -cne ('artifacts\offline\exchange-'+$record.exchangeId) -or $record.vmId -ne $VM.Id.ToString() -or $record.sizeBytes -ne 8GB -or $record.existingDisksModified -ne $false -or $record.productionApproved -ne $false -or $record.controllerNumber -ne 0 -or $record.controllerLocation -ne 2){throw 'Unrecognized exchange disk record'}
 $path=Join-Path (Join-Path $Root $record.relativeDirectory) 'factory-exchange.vhdx'
 $item=Get-Item -LiteralPath $path -ErrorAction Stop
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Exchange VHDX cannot be a link'}
 $attached=@($disks|Where-Object Path -eq $path)
 if($attached.Count -ne 1 -or $attached[0].ControllerType.ToString() -ne 'SCSI' -or $attached[0].ControllerNumber -ne 0 -or $attached[0].ControllerLocation -ne 2){throw 'Unexpected exchange attachment'}
 $vhd=Get-VHD -Path $path -ErrorAction Stop
 if($vhd.Path -ne $path -or $vhd.Size -ne 8GB -or $vhd.ParentPath -or -not $vhd.Attached -or $vhd.DiskIdentifier.ToString() -ne $record.diskIdentifier){throw 'Exchange VHDX identity changed'}
}
