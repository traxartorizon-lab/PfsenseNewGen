# Only creates a new bounded exchange VHDX through the reviewed builder.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,[switch]$Resume)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if(Test-Path -LiteralPath $resultPath){throw 'Run ID already used'}
try{
 if($Resume){$output=& (Join-Path $root 'offline\Attach-FactoryExchange.ps1')}else{$output=& (Join-Path $root 'offline\New-FactoryExchange.ps1') -Apply}
 $result=($output -join "`n")|ConvertFrom-Json
 if($result.status -ne 'attached' -or $result.existingDisksModified -ne $false){throw 'Exchange attachment not verified'}
}catch{$result=@{status='failed';message=$_.Exception.Message}}
[IO.File]::WriteAllText($resultPath,($result|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if($result.status -ne 'attached'){exit 1}
