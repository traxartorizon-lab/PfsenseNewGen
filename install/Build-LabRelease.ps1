# Builds only an unapproved laboratory release from an exact Git commit.
# No network, firmware changes, key generation or public artifact upload.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidatePattern('^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$')][string]$Version,
 [Parameter(Mandatory=$true)][ValidateRange(1,9007199254740991)][long]$Sequence,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$SourceCommit,
 [ValidatePattern('(?-i)^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')][string]$LabMachineUuid='',
 [string]$ReuseRuntimePath='',
 [ValidatePattern('^[a-f0-9]{64}$')][string]$ReuseRuntimeSourceCommit='',
 [ValidatePattern('^[a-f0-9]{64}$')][string]$ReuseRuntimeSHA256=''
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$names=@('GOROOT','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOFLAGS','CGO_ENABLED','GOCACHE','GOPATH','GOMODCACHE','GOOS','GOARCH','GOAMD64','GOWORK')
$before=@{};foreach($name in $names){$before[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
 Push-Location $root
 try {$kind=& git cat-file -t $SourceCommit;if($LASTEXITCODE -ne 0 -or $kind -ne 'commit'){throw 'Source commit not available'}}finally{Pop-Location}
 $trust=Get-Content -LiteralPath (Join-Path $root 'artifacts\release-trust.json') -Raw|ConvertFrom-Json
 $private=[IO.Path]::GetFullPath($trust.privateDirectory)
 $key=Join-Path $private 'release-private.key'
 $maintainer=[Security.Principal.WindowsIdentity]::GetCurrent().User
 foreach($path in @($private,$key)){
  $item=Get-Item -LiteralPath $path
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse point in signing identity'}
  $acl=Get-Acl -LiteralPath $path
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $maintainer.Value){throw 'Signing identity owner differs'}
  $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
  if($rules.Count -ne 2 -or @($rules|Where-Object{$_.IdentityReference.Value -notin @($maintainer.Value,'S-1-5-18') -or $_.AccessControlType.ToString() -ne 'Allow'}).Count){throw 'Unexpected access to signing identity'}
 }
 $work=Join-Path $root ('artifacts\releases\'+[Guid]::NewGuid().ToString('N'))
 $source=Join-Path $work 'source';$input=Join-Path $work 'input';$output=Join-Path $work 'signed'
 New-Item -ItemType Directory -Path $source,$input|Out-Null
 $archive=Join-Path $work 'source.tar'
 Push-Location $root
 try {& git archive --format=tar --output=$archive $SourceCommit artex-analysis pfsense dashboard;if($LASTEXITCODE -ne 0){throw 'Source export failed'}}finally{Pop-Location}
 & tar.exe -xf $archive -C $source
 if($LASTEXITCODE -ne 0){throw 'Source extraction failed'}
 $env:GOROOT=Join-Path $root '.tools\go1.27.5\go';$env:GOTOOLCHAIN='local';$env:GOPROXY='off';$env:GOSUMDB='off';$env:GOFLAGS='-mod=readonly';$env:CGO_ENABLED='0'
 $env:GOCACHE=Join-Path $root '.tools\gocache';$env:GOPATH=Join-Path $root '.tools\security-gopath';$env:GOMODCACHE=Join-Path $root '.tools\security-modcache'
 $env:GOOS='freebsd';$env:GOARCH='amd64';$env:GOAMD64='v1';$env:GOWORK='off'
 $go=Join-Path $env:GOROOT 'bin\go.exe'
 if((& $go version) -ne 'go version go1.27.5 windows/amd64'){throw 'Unexpected toolchain'}
 Push-Location (Join-Path $source 'artex-analysis')
 try {
  if($ReuseRuntimePath){
   if(-not $ReuseRuntimeSourceCommit -or -not $ReuseRuntimeSHA256){throw 'Exact previous source and verified hash required for runtime reuse'}
   Push-Location $root
   try{
    $currentTree=& git rev-parse ($SourceCommit+':artex-analysis');if($LASTEXITCODE){throw 'Current runtime tree missing'}
    $priorTree=& git rev-parse ($ReuseRuntimeSourceCommit+':artex-analysis');if($LASTEXITCODE -or $currentTree -cne $priorTree){throw 'Runtime source differs; reuse refused'}
   }finally{Pop-Location}
   $priorRuntime=Get-Item -LiteralPath $ReuseRuntimePath
   if($priorRuntime.PSIsContainer -or ($priorRuntime.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Regular previous runtime required'}
   if((Get-FileHash -LiteralPath $priorRuntime.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ReuseRuntimeSHA256){throw 'Previous verified runtime hash differs'}
   Copy-Item -LiteralPath $priorRuntime.FullName -Destination (Join-Path $input 'artexd')
  }else{
   & $go build -trimpath -buildvcs=false -ldflags=-buildid= -o (Join-Path $input 'artexd') ./cmd/artexd
   if($LASTEXITCODE -ne 0){throw 'Runtime build failed'}
  }
  $env:GOOS='windows'
  & $go build -trimpath -buildvcs=false -ldflags=-buildid= -o (Join-Path $work 'artex-release.exe') ./cmd/artex-release
  if($LASTEXITCODE -ne 0){throw 'Offline signer build failed'}
 } finally {Pop-Location}
 foreach($name in @('artex_pf.php','artex_config.php','artex_ai.inc','artex_nginx.inc','services_artex.php','artex_noc.inc','artex_noc.priv.inc','artex_noc.php','artex_noc_api.php','artex.sh')){
  $target=Join-Path $input ('pfsense\'+$name);New-Item -ItemType Directory -Path (Split-Path $target) -Force|Out-Null
  Copy-Item -LiteralPath (Join-Path $source ('pfsense\'+$name)) -Destination $target
 }
 foreach($name in @('connected.html','connected.js','connected.css','dashboard.css')){
  $target=Join-Path $input ('dashboard\'+$name);New-Item -ItemType Directory -Path (Split-Path $target) -Force|Out-Null
  Copy-Item -LiteralPath (Join-Path $source ('dashboard\'+$name)) -Destination $target
 }
 foreach($name in @('LICENSE','NOTICE.md')){Copy-Item -LiteralPath (Join-Path $source ('artex-analysis\'+$name)) -Destination (Join-Path $input $name)}
 $created=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
 $signArgs=@('sign','--source-directory',$input,'--output-directory',$output,'--private-key',$key,'--version',$Version,'--sequence',"$Sequence",'--source-commit',$SourceCommit,'--created-at',$created)
 if($LabMachineUuid){$signArgs+=@('--lab-machine-uuid',$LabMachineUuid)}
 $signed=& (Join-Path $work 'artex-release.exe') @signArgs
 if($LASTEXITCODE -ne 0){throw 'Offline signing failed'}
 $metadata=$signed|ConvertFrom-Json
 if($metadata.status -ne 'signed_locally' -or $metadata.productionReady -ne $false -or $metadata.sourceCommit -ne $SourceCommit -or [string]$metadata.labMachineUuid -cne $LabMachineUuid){throw 'Unexpected signing result'}
 $files=@(Get-ChildItem -LiteralPath $output -File|Sort-Object Name|ForEach-Object{@{name=$_.Name;bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant()}})
 $result=[ordered]@{schemaVersion=1;status='signed_lab_only';version=$Version;sequence=$Sequence;sourceCommit=$SourceCommit;relativeDirectory=[IO.Path]::GetRelativePath($root,$output);productionReady=$false;publiclyUploaded=$false;privateKeyCopied=$false;files=$files}
 if($LabMachineUuid){$result.labMachineUuid=$LabMachineUuid}
 [IO.File]::WriteAllText((Join-Path $work 'result.json'),($result|ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))
 $result|ConvertTo-Json -Depth 7 -Compress
}finally{foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$before[$name],'Process')}}
