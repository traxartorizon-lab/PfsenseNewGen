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
 function Snapshot {
  $inputs=@(& rg --files (Join-Path $root 'artex-analysis\native\imagebuild') (Join-Path $root 'artex-analysis\native\imageidentity') (Join-Path $root 'artex-analysis\native\safejson') (Join-Path $root 'artex-analysis\native\trustedexec') (Join-Path $root 'artex-analysis\cmd\artex-imagebuild') (Join-Path $root 'artex-analysis\cmd\artex-firstboot') -g '*.go')
  if($LASTEXITCODE){throw 'Source inventory failed'}
  $inputs+=Join-Path $root 'artex-analysis\go.mod'
  $inputs+=@(Join-Path $root 'offline\firstboot-config.inc';Join-Path $root 'offline\firstboot-native.php')
  $inputs+=Join-Path $root 'offline\firstboot-gate.sh'
  $inputs+=@(Join-Path $root 'offline\factory-config.inc';Join-Path $root 'offline\prepare-config.php')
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
 $inputs=@(& rg --files (Join-Path $root 'artex-analysis\native\imagebuild') (Join-Path $root 'artex-analysis\native\imageidentity') (Join-Path $root 'artex-analysis\native\safejson') (Join-Path $root 'artex-analysis\native\trustedexec') (Join-Path $root 'artex-analysis\cmd\artex-imagebuild') (Join-Path $root 'artex-analysis\cmd\artex-firstboot') -g '*.go')
 if($LASTEXITCODE){throw 'Source inventory failed'}
 $inputs+=@(Join-Path $root 'artex-analysis\go.mod';Join-Path $root 'artex-analysis\LICENSE';Join-Path $root 'artex-analysis\NOTICE.md')
 $inputs+=@(Join-Path $root 'offline\firstboot-config.inc';Join-Path $root 'offline\firstboot-native.php')
 $inputs+=Join-Path $root 'offline\firstboot-gate.sh'
 $inputs+=@(Join-Path $root 'offline\factory-config.inc';Join-Path $root 'offline\prepare-config.php')
 foreach($input in $inputs){$target=Join-Path $stage ('source\'+[IO.Path]::GetRelativePath($root,$input));New-Item -ItemType Directory -Path (Split-Path $target) -Force|Out-Null;Copy-Item -LiteralPath $input -Destination $target}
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
