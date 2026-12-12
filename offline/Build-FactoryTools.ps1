# Offline, source-snapshotted tools. This ISO is data, not an installer.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$names=@('GOROOT','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOFLAGS','CGO_ENABLED','GOCACHE','GOPATH','GOMODCACHE','GOOS','GOARCH','GOAMD64','GOWORK')
$previous=@{};foreach($name in $names){$previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try{
 $id=[Guid]::NewGuid().ToString('N')
 $directory=Join-Path $root ('artifacts\offline\tools-'+$id)
 $stage=Join-Path $directory 'media'
 New-Item -ItemType Directory -Path $stage|Out-Null
 # Transport exactly the already verified signed laboratory bundle. This is
 # private staging only: no approval, extraction or service activation.
 $releasePins=@{
  'artexd-freebsd-amd64'='0e1228a69b9f2dd69edaf7bbb95c9c82fc44516a7c6b89dd3b73140f6c814d63'
  'manifest.json'='35970cda57e48aad72cbd11c5c2fcad0dda46bb784755d7b1a6785bb8d721d00'
  'manifest.sig'='1b05488ec9b59656f266ea04c2f8b0b04673752334b6e37374ff44e9e3244062'
  'payload.tar'='e01d7dc168f388d9e8315514d1c368bc3053a3d3c593b76a26d45a15b555e1ef'
 }
 $releaseCandidates=@(Get-ChildItem -LiteralPath (Join-Path $root 'artifacts\releases') -Directory -ErrorAction Stop)
 if($releaseCandidates.Count -gt 64){throw 'Release inventory exceeds bound'}
 $releaseDirectories=@(foreach($candidate in $releaseCandidates){
  if($candidate.Name -notmatch '^[a-f0-9]{32}$' -or ($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){continue}
  $signed=Join-Path $candidate.FullName 'signed'
  if(-not (Test-Path -LiteralPath $signed -PathType Container)){continue}
  if(((Get-Item -LiteralPath $signed).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Release directory cannot be a link'}
  $entries=@(Get-ChildItem -LiteralPath $signed -Force)
  if($entries.Count -ne $releasePins.Count){continue}
  $matches=$true
  foreach($name in $releasePins.Keys){
   $path=Join-Path $signed $name
   if(-not (Test-Path -LiteralPath $path -PathType Leaf)){$matches=$false;break}
   $item=Get-Item -LiteralPath $path
   if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -gt 8MB -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $releasePins[$name]){$matches=$false;break}
  }
  if($matches){$signed}
 })
 if($releaseDirectories.Count -ne 1){throw 'Exactly one pinned signed laboratory release required'}
 $releaseDirectory=$releaseDirectories[0]
 function Snapshot {
  $inputs=@(& rg --files (Join-Path $root 'artex-analysis\native\imagebuild') (Join-Path $root 'artex-analysis\native\imageidentity') (Join-Path $root 'artex-analysis\native\update') (Join-Path $root 'artex-analysis\native\safejson') (Join-Path $root 'artex-analysis\native\trustedexec') (Join-Path $root 'artex-analysis\cmd\artex-imagebuild') (Join-Path $root 'artex-analysis\cmd\artex-firstboot') -g '*.go')
  if($LASTEXITCODE){throw 'Source inventory failed'}
  $inputs+=Join-Path $root 'artex-analysis\go.mod'
  $inputs+=@(Join-Path $root 'offline\firstboot-config.inc';Join-Path $root 'offline\firstboot-native.php';Join-Path $root 'offline\firstboot-recover.php')
  $inputs+=Join-Path $root 'offline\firstboot-gate.sh'
  $inputs+=@(Join-Path $root 'offline\factory-config.inc';Join-Path $root 'offline\prepare-config.php')
  $inputs+=@($releasePins.Keys|ForEach-Object{Join-Path $releaseDirectory $_})
  return (@($inputs|Sort-Object|ForEach-Object{([IO.Path]::GetRelativePath($root,$_))+':'+(Get-FileHash -LiteralPath $_).Hash}) -join "`n")
 }
 $env:GOROOT=Join-Path $root '.tools\go1.27.5\go';$env:GOTOOLCHAIN='local';$env:GOPROXY='off';$env:GOSUMDB='off';$env:GOFLAGS='-mod=readonly';$env:CGO_ENABLED='0'
 $env:GOCACHE=Join-Path $root '.tools\gocache';$env:GOPATH=Join-Path $root '.tools\gopath';$env:GOMODCACHE=Join-Path $root '.tools\gomodcache'
 $env:GOOS='windows';$env:GOARCH='amd64';$env:GOAMD64='v1';$env:GOWORK='off'
 $go=Join-Path $env:GOROOT 'bin\go.exe'
 Push-Location (Join-Path $root 'artex-analysis')
 try{
  & $go fmt ./native/imagebuild ./native/imageidentity ./native/trustedexec ./cmd/artex-imagebuild ./cmd/artex-firstboot
  if($LASTEXITCODE){throw 'Formatting failed'}
  $before=Snapshot
  & $go test ./native/imagebuild ./native/imageidentity
  if($LASTEXITCODE){throw 'Factory tool tests failed'}
  & $go vet ./native/imagebuild ./native/imageidentity ./cmd/artex-imagebuild ./cmd/artex-firstboot
  if($LASTEXITCODE){throw 'Factory tool vet failed'}
  $original=Join-Path $root 'artifacts\media\netgate-installer-v1.2-RELEASE-amd64.iso'
  $originalInfo=Get-Item -LiteralPath $original
  if(($originalInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Original ISO cannot be a link'}
  $originalLock=[IO.File]::Open($original,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   $originalHash=(Get-FileHash -LiteralPath $original).Hash.ToLowerInvariant()
   if($originalHash -ne 'f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96'){throw 'Original installer ISO changed'}
   $master=@(& tar.exe -xOf $original 'etc/master.passwd');if($LASTEXITCODE){throw 'Original account template unavailable'}
   $groups=@(& tar.exe -xOf $original 'etc/group');if($LASTEXITCODE){throw 'Original group template unavailable'}
   $request=@{schemaVersion=1;sourceSha256=$originalHash;master=(($master -join "`n")+"`n");group=(($groups -join "`n")+"`n")}|ConvertTo-Json -Compress
   $locked=$request|& $go run -trimpath ./cmd/artex-imagebuild --sanitize-installer-accounts
   if($LASTEXITCODE){throw 'Original account sanitization failed'}
   [IO.File]::WriteAllText((Join-Path $stage 'stock-accounts.json'),($locked -join "`n"),[Text.UTF8Encoding]::new($false))
  }finally{$originalLock.Dispose();$master=$null;$groups=$null;$request=$null}
  $env:GOOS='freebsd'
  & $go build -trimpath -buildvcs=false -o (Join-Path $stage 'imagebuild') ./cmd/artex-imagebuild
  if($LASTEXITCODE){throw 'Factory builder compile failed'}
  & $go test -c -trimpath -o (Join-Path $stage 'imagetests') ./native/imagebuild
  if($LASTEXITCODE){throw 'Factory native tests compile failed'}
  & $go test -c -trimpath -o (Join-Path $stage 'identitytests') ./native/imageidentity
  if($LASTEXITCODE){throw 'Factory identity native tests compile failed'}
  & $go build -trimpath -buildvcs=false -o (Join-Path $stage 'firstboot') ./cmd/artex-firstboot
  if($LASTEXITCODE){throw 'Factory identity initializer compile failed'}
 }finally{Pop-Location}
 $inputs=@(& rg --files (Join-Path $root 'artex-analysis\native\imagebuild') (Join-Path $root 'artex-analysis\native\imageidentity') (Join-Path $root 'artex-analysis\native\update') (Join-Path $root 'artex-analysis\native\safejson') (Join-Path $root 'artex-analysis\native\trustedexec') (Join-Path $root 'artex-analysis\cmd\artex-imagebuild') (Join-Path $root 'artex-analysis\cmd\artex-firstboot') -g '*.go')
 if($LASTEXITCODE){throw 'Source inventory failed'}
 $inputs+=@(Join-Path $root 'artex-analysis\go.mod';Join-Path $root 'artex-analysis\LICENSE';Join-Path $root 'artex-analysis\NOTICE.md')
 $inputs+=@(Join-Path $root 'offline\firstboot-config.inc';Join-Path $root 'offline\firstboot-native.php';Join-Path $root 'offline\firstboot-recover.php')
 $inputs+=Join-Path $root 'offline\firstboot-gate.sh'
 $inputs+=@(Join-Path $root 'offline\factory-config.inc';Join-Path $root 'offline\prepare-config.php')
 foreach($input in $inputs){$target=Join-Path $stage ('source\'+[IO.Path]::GetRelativePath($root,$input));New-Item -ItemType Directory -Path (Split-Path $target) -Force|Out-Null;Copy-Item -LiteralPath $input -Destination $target}
 New-Item -ItemType Directory -Path (Join-Path $stage 'lab-release')|Out-Null
 foreach($name in $releasePins.Keys){
  $target=Join-Path $stage ('lab-release\'+$name)
  Copy-Item -LiteralPath (Join-Path $releaseDirectory $name) -Destination $target
  if((Get-FileHash -LiteralPath $target).Hash.ToLowerInvariant() -cne $releasePins[$name]){throw 'Signed release transport hash mismatch'}
 }
 if((Snapshot) -cne $before){throw 'Sources changed during build'}
 $files=@(Get-ChildItem -LiteralPath $stage -Recurse -File|Sort-Object FullName|ForEach-Object{@{path=[IO.Path]::GetRelativePath($stage,$_.FullName).Replace([char]92,[char]47);sha256=(Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant();bytes=$_.Length}})
 $manifest=@{schemaVersion=1;purpose='factory_tree_tools_lab';buildId=$id;bootable=$false;files=$files}
 [IO.File]::WriteAllText((Join-Path $stage 'manifest.json'),($manifest|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
 $iso=Join-Path $directory 'factory-tools.iso'
 & tar.exe -c --format=iso9660 -f $iso -C $stage .
 if($LASTEXITCODE){throw 'Data ISO generation failed'}
 $stream=[IO.File]::Open($iso,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{if($stream.Length -gt 64MB){throw 'Factory tools exceed fixed geometry'};$stream.SetLength(64MB)}finally{$stream.Dispose()}
 $result=@{schemaVersion=1;buildId=$id;relativeDirectory=[IO.Path]::GetRelativePath($root,$directory);isoSha256=(Get-FileHash -LiteralPath $iso).Hash.ToLowerInvariant();manifestSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'manifest.json')).Hash.ToLowerInvariant();builderSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'imagebuild')).Hash.ToLowerInvariant();nativeTestsSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'imagetests')).Hash.ToLowerInvariant();bootable=$false;productionApproved=$false}
 $result.identityTestsSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'identitytests')).Hash.ToLowerInvariant()
 $result.firstbootSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'firstboot')).Hash.ToLowerInvariant()
 [IO.File]::WriteAllText((Join-Path $root 'artifacts\offline\latest-tools.json'),($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
 $result|ConvertTo-Json -Compress
}finally{foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}}
