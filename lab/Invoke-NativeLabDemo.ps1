<# Operator-only laboratory actions; never called by the analytical model.
Fixed FreeBSD guest commands, not Windows desktop or authentication automation. #>
[CmdletBinding()]
param(
 [ValidateSet('RunNativeDemo','ExitShell')][string]$Action='RunNativeDemo',
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedFrameSha256,
 [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId
)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$resultPath=Join-Path $root ('artifacts\lab-setup\'+$RunId+'.json')
if (Test-Path -LiteralPath $resultPath) { throw 'Run ID already used.' }
try {
 Import-Module Hyper-V -ErrorAction Stop
 $vm=Get-VM -Name PfsenseLigth-Lab -ErrorAction Stop
 $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
 if ($vm.ConfigurationLocation -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab') -or $disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx')) { throw 'Unexpected VM ownership.' }
 $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
 if ($adapters.Count -ne 2) { throw 'Unexpected topology.' }
 foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')) { if (@($adapters | Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Offline isolation required.' } }
 $snapshotId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -RunId $snapshotId -Action Snapshot
 $snapshot=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$snapshotId+'.json')) -Raw | ConvertFrom-Json
 if ($snapshot.status -ne 'captured' -or $snapshot.frameSha256 -ne $ExpectedFrameSha256) { throw 'Guest frame changed; inspect before retry.' }
 if ($Action -eq 'ExitShell') { $command='exit' } else {
  $build=Get-Content -LiteralPath (Join-Path $root 'artifacts\native\latest-build.json') -Raw | ConvertFrom-Json
  if ($build.status -ne 'built' -or $build.relativeDirectory -notmatch '^artifacts[\\/]native[\\/][a-f0-9]{32}$' -or $build.freebsdSha256 -notmatch '^[a-f0-9]{64}$' -or $build.manifestSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Invalid native build record.' }
  $image=Join-Path (Join-Path $root $build.relativeDirectory) 'pfsense-ligth-native-data.iso'
  $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
  if ($dvd.Count -ne 1 -or $dvd[0].Path -ne $image -or (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant() -ne $build.isoSha256) { throw 'Unexpected native media.' }
  $body=@'
set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); d=/usr/local/share/pfsense-ligth-lab; if mount_cd9660 -o ro /dev/cd0 "$m"; then trap "umount \"$m\" && rmdir \"$m\"" EXIT; else rmdir "$m"; exit 70; fi; [ "$(sha256 -q "$m/manifest.json")" = "__MANIFEST__" ] || exit 71; [ "$(sha256 -q "$m/agent")" = "__AGENT__" ] || exit 72; if [ -L "$d" ]; then exit 73; fi; if [ -e "$d" ]; then [ -d "$d" ] && [ "$(stat -f %u "$d")" = 0 ] && [ "$(stat -f %Lp "$d")" = 755 ] || exit 74; else install -d -m 0755 -o root -g wheel "$d"; fi; for f in agent policy.json eveconf.json eve.jsonl; do if [ -L "$d/$f" ]; then exit 75; fi; install -m 0444 -o root -g wheel "$m/$f" "$d/$f"; done; chmod 0555 "$d/agent"; printf "NATIVE_LAB_RESULT\n"; env GOMEMLIMIT=64MiB su -m nobody -c "$d/agent -config $d/policy.json -source-config $d/eveconf.json -input $d/eve.jsonl -lab-envelopes -lab-retime -analysis fixture -compact"; umount "$m"; rmdir "$m"; trap - EXIT
'@
  $body=$body.Replace('__MANIFEST__',$build.manifestSha256).Replace('__AGENT__',$build.freebsdSha256)
  $command='/bin/sh -c '+[char]39+$body.Trim()+[char]39
 }
 $system=Get-WmiObject -Namespace 'root\virtualization\v2' -Class Msvm_ComputerSystem -Filter ("Name='"+$vm.Id.ToString()+"'") -ErrorAction Stop
 $keyboard=@($system.GetRelated('Msvm_Keyboard'))
 if ($keyboard.Count -ne 1) { throw 'Guest keyboard not unique.' }
 if ($command.Length -gt 2048 -or $command -match '[^\x20-\x7e]') { throw 'Unexpected guest command encoding or length.' }
 # Hyper-V Unicode TypeText is not consumed by this FreeBSD console. Use
 # documented virtual keys for this fixed ASCII operator command instead.
 $punct=@{32=@(0x20,$false);33=@(0x31,$true);34=@(0xDE,$true);35=@(0x33,$true);36=@(0x34,$true);37=@(0x35,$true);38=@(0x37,$true);39=@(0xDE,$false);40=@(0x39,$true);41=@(0x30,$true);42=@(0x38,$true);43=@(0xBB,$true);44=@(0xBC,$false);45=@(0xBD,$false);46=@(0xBE,$false);47=@(0xBF,$false);58=@(0xBA,$true);59=@(0xBA,$false);60=@(0xBC,$true);61=@(0xBB,$false);62=@(0xBE,$true);63=@(0xBF,$true);64=@(0x32,$true);91=@(0xDB,$false);92=@(0xDC,$false);93=@(0xDD,$false);94=@(0x36,$true);95=@(0xBD,$true);96=@(0xC0,$false);123=@(0xDB,$true);124=@(0xDC,$true);125=@(0xDD,$true);126=@(0xC0,$true)}
 foreach($character in $command.ToCharArray()) {
  $value=[int][char]$character;$shift=$false
  if($value -ge 97 -and $value -le 122){$key=$value-32}
  elseif($value -ge 65 -and $value -le 90){$key=$value;$shift=$true}
  elseif($value -ge 48 -and $value -le 57){$key=$value}
  elseif($punct.ContainsKey($value)){$key=$punct[$value][0];$shift=$punct[$value][1]}
  else{throw 'Unsupported guest character.'}
  if($shift -and $keyboard[0].PressKey([uint32]0x10).ReturnValue -ne 0){throw 'Guest shift not confirmed.'}
  try{if($keyboard[0].TypeKey([uint32]$key).ReturnValue -ne 0){throw 'Guest key not confirmed.'}}
  finally{if($shift){$null=$keyboard[0].ReleaseKey([uint32]0x10)}}
 }
 $entered=$keyboard[0].TypeKey([uint32]0x0D)
 if ($entered.ReturnValue -ne 0) { throw 'Guest submission not confirmed.' }
 $result=@{status='submitted';runId=$RunId;action=$Action;executionSuccessNotYetVerified=$true}
} catch { $result=@{status='failed';runId=$RunId;message=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
if ($result.status -ne 'submitted') { exit 1 }
