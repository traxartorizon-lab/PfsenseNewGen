[CmdletBinding()]
param([string]$SignedLabRecord='')
$ErrorActionPreference='Stop'
$environmentNames=@('GOROOT','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOFLAGS','CGO_ENABLED','GOCACHE','GOPATH','GOMODCACHE','GOOS','GOARCH')
$previousEnvironment=@{}
foreach($name in $environmentNames){$previousEnvironment[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
function InputSnapshot {
 $inputs=@(& rg --files (Join-Path $root 'artex-analysis') (Join-Path $root 'pfsense') (Join-Path $root 'dashboard') (Join-Path $root 'config') (Join-Path $root 'fixtures') (Join-Path $root 'lab') (Join-Path $root 'install') -g '*.go' -g go.mod -g LICENSE -g NOTICE.md -g '*.php' -g '*.inc' -g '*.sh' -g '*.ps1' -g '*.json' -g '*.jsonl' -g '*.js' -g '*.html' -g '*.css' -g '*.pub' -g '!vm/**')
 if($LASTEXITCODE -ne 0){throw 'Build source inventory failed'}
 return (@($inputs|Sort-Object|ForEach-Object {([IO.Path]::GetRelativePath($root,$_))+':'+(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash}) -join "`n")
}
$buildId=[Guid]::NewGuid().ToString('N')
$directory=Join-Path $root ('artifacts\native\'+$buildId)
$stage=Join-Path $directory 'media'
New-Item -ItemType Directory -Path $stage | Out-Null
$env:GOROOT=Join-Path $root '.tools\go1.27.5\go'
$env:GOTOOLCHAIN='local';$env:GOPROXY='off';$env:GOSUMDB='off';$env:GOFLAGS='-mod=readonly';$env:CGO_ENABLED='0'
$env:GOCACHE=Join-Path $root '.tools\gocache';$env:GOPATH=Join-Path $root '.tools\gopath';$env:GOMODCACHE=Join-Path $root '.tools\gomodcache'
$env:GOOS='windows';$env:GOARCH='amd64'
$go=Join-Path $env:GOROOT 'bin\go.exe'
Push-Location (Join-Path $root 'artex-analysis')
try {
 & $go fmt ./...
 if($LASTEXITCODE -ne 0){throw 'go fmt failed'}
 $inputSnapshot=InputSnapshot
 & $go test -count=1 -json ./... | Set-Content -LiteralPath (Join-Path $directory 'tests.jsonl') -Encoding utf8
 if($LASTEXITCODE -ne 0){throw 'Native tests failed'}
 & $go vet ./...
 if($LASTEXITCODE -ne 0){throw 'go vet failed'}
 & $go build -trimpath -o (Join-Path $directory 'native-windows-amd64.exe') ./cmd/pfsense-ligth
 if($LASTEXITCODE -ne 0){throw 'Windows build failed'}
 $env:GOOS='freebsd'
 & $go build -trimpath -o (Join-Path $stage 'agent') ./cmd/pfsense-ligth
 if($LASTEXITCODE -ne 0){throw 'FreeBSD build failed'}
 & $go build -trimpath -o (Join-Path $stage 'localcheck') ./cmd/local-source-lab
 if($LASTEXITCODE -ne 0){throw 'Local source laboratory verifier build failed'}
 & $go build -trimpath -o (Join-Path $stage 'pfenforce') ./cmd/artex-lab-enforce
 if($LASTEXITCODE -ne 0){throw 'PF laboratory verifier build failed'}
 & $go build -trimpath -o (Join-Path $stage 'artexd') ./cmd/artexd
 if($LASTEXITCODE -ne 0){throw 'Native runtime build failed'}
 & $go test -c -trimpath -o (Join-Path $stage 'localtests') ./native/localinput
 if($LASTEXITCODE -ne 0){throw 'FreeBSD local source test build failed'}
 & $go test -c -trimpath -o (Join-Path $stage 'updatetests') ./native/update
 if($LASTEXITCODE -ne 0){throw 'FreeBSD integration installer test build failed'}
 & $go test -c -trimpath -o (Join-Path $stage 'behaviortests') ./native/behavior
 if($LASTEXITCODE -ne 0){throw 'FreeBSD collector test build failed'}
 & $go test -c -trimpath -o (Join-Path $stage 'daemontests') ./native/daemon
 if($LASTEXITCODE -ne 0){throw 'FreeBSD supervisor test build failed'}
} finally {Pop-Location}
$copies=@{'config\lab.json'='policy.json';'config\suricata-lab.json'='eveconf.json';'fixtures\eve.synthetic.jsonl'='eve.jsonl';'artex-analysis\LICENSE'='LICENSE';'artex-analysis\NOTICE.md'='NOTICE.md'}
foreach($source in $copies.Keys){Copy-Item -LiteralPath (Join-Path $root $source) -Destination (Join-Path $stage $copies[$source])}
$sources=@(& rg --files (Join-Path $root 'artex-analysis') -g '*.go' -g go.mod -g LICENSE -g NOTICE.md)
if($LASTEXITCODE -ne 0){throw 'Source inventory failed'}
foreach($source in $sources){$relative=[IO.Path]::GetRelativePath($root,$source);$target=Join-Path $stage ('source\'+$relative);New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null;Copy-Item -LiteralPath $source -Destination $target}
$gatewaySources=@(& rg --files (Join-Path $root 'pfsense') -g '*.php' -g '*.inc' -g '*.sh')
if($LASTEXITCODE -ne 0){throw 'Gateway source inventory failed'}
foreach($source in $gatewaySources){$relative=[IO.Path]::GetRelativePath($root,$source);$target=Join-Path $stage ('source\'+$relative);New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null;Copy-Item -LiteralPath $source -Destination $target}
$installerSources=@(& rg --files (Join-Path $root 'install') -g '*.sh' -g '*.pub')
if($LASTEXITCODE -ne 0){throw 'Installer source inventory failed'}
foreach($source in $installerSources){$relative=[IO.Path]::GetRelativePath($root,$source);$target=Join-Path $stage ('source\'+$relative);New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null;Copy-Item -LiteralPath $source -Destination $target}
foreach($name in @('connected.html','connected.js','connected.css','dashboard.css')){$target=Join-Path $stage ('source\dashboard\'+$name);New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null;Copy-Item -LiteralPath (Join-Path $root ('dashboard\'+$name)) -Destination $target}
if($SignedLabRecord){
 $recordPath=[IO.Path]::GetFullPath($SignedLabRecord)
 $allowedRoot=[IO.Path]::GetFullPath((Join-Path $root 'artifacts\releases'))+[IO.Path]::DirectorySeparatorChar
 $parent=Split-Path $recordPath
 if(-not $recordPath.StartsWith($allowedRoot,[StringComparison]::OrdinalIgnoreCase) -or (Split-Path $recordPath -Leaf) -ne 'result.json' -or (Split-Path $parent -Leaf) -notmatch '^[a-f0-9]{32}$'){throw 'Expected owned laboratory release record'}
 $release=Get-Content -LiteralPath $recordPath -Raw|ConvertFrom-Json
 $releaseDirectory=[IO.Path]::GetFullPath((Join-Path $root $release.relativeDirectory))
 if($release.status -ne 'signed_lab_only' -or $release.productionReady -ne $false -or $releaseDirectory -ne (Join-Path $parent 'signed') -or $release.sourceCommit -notmatch '^[a-f0-9]{64}$' -or $release.files.Count -ne 4){throw 'Expected unapproved signed laboratory release'}
 foreach($name in @('manifest.json','manifest.sig','payload.tar','artexd-freebsd-amd64')){
  $entry=@($release.files|Where-Object name -eq $name)
  $path=Join-Path $releaseDirectory $name
  if($entry.Count -ne 1 -or $entry[0].sha256 -notmatch '^[a-f0-9]{64}$' -or (Get-Item -LiteralPath $path).Length -ne $entry[0].bytes -or (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -ne $entry[0].sha256){throw 'Laboratory release artifact changed'}
  if($name -ne 'artexd-freebsd-amd64'){
   $destination=Join-Path $stage ('labrelease\'+$name);New-Item -ItemType Directory -Path (Split-Path $destination) -Force|Out-Null
   Copy-Item -LiteralPath $path -Destination $destination
  }
 }
}
foreach($source in @('config\lab.json','config\suricata-lab.json','fixtures\eve.synthetic.jsonl','fixtures\suspicions.jsonl','lab\Build-NativeLabMedia.ps1','lab\Attach-NativeLabMedia.ps1','lab\Invoke-NativeLabDemo.ps1','lab\Invoke-LabMenu.ps1')){$target=Join-Path $stage ('source\'+$source);New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null;Copy-Item -LiteralPath (Join-Path $root $source) -Destination $target}
if((InputSnapshot) -cne $inputSnapshot){throw 'Sources changed during build; do not attach or publish mixed media'}
$files=@(Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {[ordered]@{path=[IO.Path]::GetRelativePath($stage,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
$manifest=[ordered]@{schemaVersion=1;purpose='native_simulation_lab_data_only';bootable=$false;buildId=$buildId;toolchain=(& $go version);files=$files;firewallMutationsImplemented=$false;externalModules=@();defaultNetworkCalls=$false}
[IO.File]::WriteAllText((Join-Path $stage 'manifest.json'),($manifest | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
$iso=Join-Path $directory 'pfsense-ligth-native-data.iso'
tar.exe -c --format=iso9660 -f $iso -C $stage .
if($LASTEXITCODE -ne 0){throw 'Data ISO creation failed'}
# Keep the virtual DVD geometry stable across laboratory builds. The ISO9660
# volume remains unchanged; trailing zeros are outside its declared volume.
$isoStream=[IO.File]::Open($iso,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {if($isoStream.Length -gt 128MB){throw 'Laboratory media exceeds its fixed geometry'};$isoStream.SetLength(128MB)} finally {$isoStream.Dispose()}
$tests=@(Get-Content -LiteralPath (Join-Path $directory 'tests.jsonl') | ForEach-Object {$_ | ConvertFrom-Json})
$result=[ordered]@{status='built';buildId=$buildId;relativeDirectory=[IO.Path]::GetRelativePath($root,$directory);testsPassed=@($tests | Where-Object {$_.Action -eq 'pass' -and $_.Test -and $_.Test -notmatch '/'}).Count;testsFailed=@($tests | Where-Object Action -eq 'fail').Count;freebsdBytes=(Get-Item -LiteralPath (Join-Path $stage 'agent')).Length;freebsdSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'agent') -Algorithm SHA256).Hash.ToLowerInvariant();isoSha256=(Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash.ToLowerInvariant();manifestSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant();vetPassed=$true;guestExecutionVerified=$false}
$result.localCheckSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'localcheck') -Algorithm SHA256).Hash.ToLowerInvariant()
$result.pfEnforceSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'pfenforce') -Algorithm SHA256).Hash.ToLowerInvariant()
$result.localTestsSha256=(Get-FileHash -LiteralPath (Join-Path $stage 'localtests') -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $directory 'build-result.json'),($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $root 'artifacts\native\latest-build.json'),($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
$result | ConvertTo-Json -Compress
} finally {
 foreach($name in $environmentNames){
  if($null -eq $previousEnvironment[$name]){Remove-Item -LiteralPath ('Env:\'+$name) -ErrorAction SilentlyContinue}
  else{[Environment]::SetEnvironmentVariable($name,$previousEnvironment[$name],'Process')}
 }
}
