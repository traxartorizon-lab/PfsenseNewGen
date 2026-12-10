# No Hyper-V calls: exercise rejection boundaries with isolated fixtures.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Assert-OwnedLabDisks.ps1')
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$fixture=Join-Path $project ('artifacts\disk-guard-tests-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture|Out-Null
$vm=[pscustomobject]@{Id=[guid]'4a72e797-ec6a-4408-88e3-6937bb6fca3a';ConfigurationLocation=(Join-Path $fixture 'lab\vm\PfsenseLigth-Lab')}
$original=[pscustomobject]@{Path=(Join-Path $fixture 'lab\vm\PfsenseLigth-Lab.vhdx')}
$script:fixtureDisks=@($original)
function Get-VMHardDiskDrive {param($VM,$ErrorAction);return $script:fixtureDisks}
function Get-VHD {param($Path,$ErrorAction);return $script:fixtureVhd}
function Rejects([scriptblock]$Operation){$rejected=$false;try{& $Operation}catch{$rejected=$true};if(-not $rejected){throw 'Unsafe disk binding accepted'}}
Assert-OwnedLabDisks -VM $vm -Root $fixture
$vm.Id=[guid]::NewGuid();Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture};$vm.Id=[guid]'4a72e797-ec6a-4408-88e3-6937bb6fca3a'
$script:fixtureDisks=@($original,[pscustomobject]@{Path='\\.\PhysicalDrive0'})
Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture}
$id=[guid]::NewGuid().ToString('N')
$relative='artifacts\offline\exchange-'+$id
$directory=Join-Path $fixture $relative
New-Item -ItemType Directory -Path $directory -Force|Out-Null
$path=Join-Path $directory 'factory-exchange.vhdx'
[IO.File]::WriteAllText($path,'inert fixture, not a disk')
$identifier=[guid]::NewGuid().ToString()
$record=@{schemaVersion=1;purpose='factory_artifact_exchange';exchangeId=$id;relativeDirectory=$relative;vmId=$vm.Id.ToString();sizeBytes=8GB;existingDisksModified=$false;productionApproved=$false;controllerNumber=0;controllerLocation=2;diskIdentifier=$identifier}
$recordPath=Join-Path $fixture 'artifacts\offline\latest-exchange.json'
[IO.File]::WriteAllText($recordPath,($record|ConvertTo-Json))
$exchange=[pscustomobject]@{Path=$path;ControllerType='SCSI';ControllerNumber=0;ControllerLocation=2}
$script:fixtureDisks=@($original,$exchange)
$script:fixtureVhd=[pscustomobject]@{Path=$path;Size=8GB;ParentPath='';Attached=$true;DiskIdentifier=[guid]$identifier}
Assert-OwnedLabDisks -VM $vm -Root $fixture
$script:fixtureVhd.DiskIdentifier=[guid]::NewGuid();Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture}
$script:fixtureVhd.DiskIdentifier=[guid]$identifier
$script:fixtureVhd.ParentPath='foreign-parent.vhdx';Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture};$script:fixtureVhd.ParentPath=''
$exchange.ControllerLocation=1;Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture};$exchange.ControllerLocation=2
$script:fixtureDisks+= [pscustomobject]@{Path='unrecorded.vhdx'};Rejects {Assert-OwnedLabDisks -VM $vm -Root $fixture}
Write-Output 'Disk guard: 2 valid bindings accepted; 6 unsafe bindings rejected; no Hyper-V operation'
