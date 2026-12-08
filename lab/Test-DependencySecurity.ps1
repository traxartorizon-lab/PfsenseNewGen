# Queries only the official Go vulnerability database. Installs nothing.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$names=@('GOROOT','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOFLAGS','CGO_ENABLED','GOCACHE','GOPATH','GOMODCACHE','GOOS','GOARCH','PATH','GOVULNDB')
$previous=@{}
foreach($name in $names){$previous[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try {
 $env:GOROOT=Join-Path $root '.tools\go1.27.5\go'
 $env:GOTOOLCHAIN='local';$env:GOPROXY='off';$env:GOSUMDB='off';$env:GOFLAGS='-mod=readonly';$env:CGO_ENABLED='0'
 $env:GOCACHE=Join-Path $root '.tools\gocache';$env:GOPATH=Join-Path $root '.tools\gopath';$env:GOMODCACHE=Join-Path $root '.tools\gomodcache'
 $env:PATH=(Join-Path $env:GOROOT 'bin')+';'+$env:PATH
 $env:GOVULNDB='https://vuln.go.dev'
 $go=Join-Path $env:GOROOT 'bin\go.exe'
 $scanner=Join-Path $root '.tools\security-bin\govulncheck.exe'
 $version=& $go version
 if($LASTEXITCODE -ne 0 -or $version -ne 'go version go1.27.5 windows/amd64'){throw 'Unexpected Go toolchain'}
 $scannerBuild=(& $go version -m $scanner) -join "`n"
 if($LASTEXITCODE -ne 0 -or $scannerBuild -notmatch 'mod\s+golang.org/x/vuln\s+v1\.10\.0\s'){throw 'Expected locally built official govulncheck v1.10.0'}
 $package=Get-Content -LiteralPath (Join-Path $root 'package.json') -Raw | ConvertFrom-Json
 foreach($field in @('dependencies','devDependencies','optionalDependencies','peerDependencies')){
  if($package.$field -and @($package.$field.PSObject.Properties).Count -gt 0){throw 'JavaScript dependency inventory changed: review dependencies and lockfile before proceeding'}
 }
 $dir=Join-Path $root ('artifacts\security\'+[DateTime]::UtcNow.ToString('yyyy-MM-dd')+'-'+[Guid]::NewGuid().ToString('N'))
 New-Item -ItemType Directory -Path $dir | Out-Null
 $targets=@();$failed=$false
 Push-Location (Join-Path $root 'artex-analysis')
 try {
  $modules=@(& $go list -m all)
  if($LASTEXITCODE -ne 0 -or $modules.Count -ne 1 -or $modules[0] -ne 'github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis'){throw 'Go module inventory changed: review external modules before proceeding'}
  foreach($target in @('freebsd','windows')){
   $env:GOOS=$target;$env:GOARCH='amd64'
   $path=Join-Path $dir ('govulncheck-'+$target+'.json')
   & $scanner -json ./... | Set-Content -LiteralPath $path -Encoding utf8
   $code=$LASTEXITCODE
   $raw=Get-Content -LiteralPath $path -Raw
   $findings=[regex]::Matches($raw,'"finding"\s*:').Count
   $validConfig=$raw -match '"scanner_version"\s*:\s*"v1\.10\.0"' -and $raw -match '"go_version"\s*:\s*"go1\.27\.5"'
   $db=[regex]::Match($raw,'"db_last_modified"\s*:\s*"([^"]+)"').Groups[1].Value
   $passed=$code -eq 0 -and $validConfig -and $db -ne '' -and $findings -eq 0
   if(-not $passed){$failed=$true}
   $targets+=@{os=$target;arch='amd64';exitCode=$code;findingRecords=$findings;databaseUpdatedAt=$db;passed=$passed;reportSha256=(Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()}
  }
 } finally {Pop-Location}
 $report=[ordered]@{schemaVersion=1;checkedAt=[DateTime]::UtcNow.ToString('o');toolchain=$version;scanner='govulncheck v1.10.0';scannerSha256=(Get-FileHash -LiteralPath $scanner).Hash.ToLowerInvariant();thirdPartyGoModules=@();thirdPartyJavaScriptDependencies=@();targets=$targets;sourceScanPassed=(-not $failed);coversPfSenseBase=$false;productionApproved=$false;zeroVulnerabilityGuarantee=$false}
 [IO.File]::WriteAllText((Join-Path $dir 'result.json'),($report|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 $report | ConvertTo-Json -Depth 8 -Compress
 if($failed){throw 'Vulnerability scan failed or found vulnerable reachable symbols; inspect reports'}
} finally {
 foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$previous[$name],'Process')}
}
