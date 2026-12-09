# Offline signing identity, outside the public repository, with a private DACL.
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateRoot='D:\ProjetosCODEX\.pfsense-signing'
if(-not $Apply){@{status='plan';algorithm='Ed25519';privateRoot=$privateRoot;privateKeyPublished=$false}|ConvertTo-Json -Compress;return}
$registry=Join-Path $root 'artifacts\release-trust.json'
if(Test-Path -LiteralPath $registry){throw 'Signing identity already provisioned; never replace the trust anchor implicitly'}
$bootstrapPath=Join-Path $PSScriptRoot 'install.sh'
$bootstrap=[IO.File]::ReadAllText($bootstrapPath)
if(-not $bootstrap.Contains('__ARTEX_ED25519_PUBLIC_KEY_PEM__')){throw 'Bootstrap already has a trust anchor; explicit rotation required'}
$dir=Join-Path $privateRoot ([Guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $dir){throw 'Private directory must be new'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
foreach($principal in @($sid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
 $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($principal,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
}
if(Test-Path -LiteralPath $privateRoot){
 $parent=Get-Item -LiteralPath $privateRoot
 if(-not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or (Get-Acl -LiteralPath $privateRoot).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'Private root is not owned by this maintainer'}
}else{New-Item -ItemType Directory -Path $privateRoot|Out-Null}
Set-Acl -LiteralPath $privateRoot -AclObject $acl
New-Item -ItemType Directory -Path $dir|Out-Null
Set-Acl -LiteralPath $dir -AclObject $acl
$actual=Get-Acl -LiteralPath $dir
if(-not $actual.AreAccessRulesProtected){throw 'Private ACL was not applied'}
$rules=@($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
if($rules.Count -ne 2 -or @($rules|Where-Object{$_.IdentityReference.Value -notin @($sid.Value,'S-1-5-18') -or $_.AccessControlType.ToString() -ne 'Allow'}).Count){throw 'Unexpected signing-directory access'}
$go=Join-Path $root '.tools\go1.27.5\go\bin\go.exe'
$names=@('GOROOT','GOTOOLCHAIN','GOPROXY','GOSUMDB','GOCACHE','GOPATH','GOMODCACHE','CGO_ENABLED','GOOS','GOARCH','GOFLAGS')
$before=@{};foreach($name in $names){$before[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
try{
 $env:GOROOT=Join-Path $root '.tools\go1.27.5\go';$env:GOTOOLCHAIN='local';$env:GOPROXY='off';$env:GOSUMDB='off';$env:CGO_ENABLED='0'
 $env:GOOS='windows';$env:GOARCH='amd64';$env:GOFLAGS='-mod=readonly'
 $env:GOCACHE=Join-Path $root '.tools\gocache';$env:GOPATH=Join-Path $root '.tools\gopath';$env:GOMODCACHE=Join-Path $root '.tools\gomodcache'
 Push-Location (Join-Path $root 'artex-analysis')
 try{$result=& $go run ./cmd/artex-release keygen -directory $dir;if($LASTEXITCODE -ne 0){throw 'Key generation failed'}}finally{Pop-Location}
 $metadata=$result|ConvertFrom-Json
 if($metadata.status -ne 'created' -or $metadata.publicKeyHex -notmatch '^[a-f0-9]{64}$'){throw 'Invalid public identity result'}
 $public=[IO.File]::ReadAllText((Join-Path $dir 'release-public.pem')).Trim()
 [IO.File]::WriteAllText($bootstrapPath,$bootstrap.Replace('__ARTEX_ED25519_PUBLIC_KEY_PEM__',$public),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'release-public.pub'),$public+"`n",[Text.UTF8Encoding]::new($false))
 $trustPath=Join-Path $root 'artex-analysis\native\update\trust.go'
 $trust=[IO.File]::ReadAllText($trustPath)
 if(-not $trust.Contains('const releasePublicKeyHex = ""')){throw 'Runtime already has a trust anchor; explicit rotation required'}
 [IO.File]::WriteAllText($trustPath,$trust.Replace('const releasePublicKeyHex = ""',('const releasePublicKeyHex = "'+$metadata.publicKeyHex+'"')),[Text.UTF8Encoding]::new($false))
 $record=[ordered]@{schemaVersion=1;privateDirectory=$dir;publicKeyHex=$metadata.publicKeyHex;algorithm='Ed25519';privateAclVerified=$true;privateKeyPublished=$false}
 [IO.File]::WriteAllText($registry,($record|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
 @{status='provisioned';publicKeyHex=$metadata.publicKeyHex;privateAclVerified=$true;privateKeyPublished=$false}|ConvertTo-Json -Compress
}finally{foreach($name in $names){[Environment]::SetEnvironmentVariable($name,$before[$name],'Process')}}
