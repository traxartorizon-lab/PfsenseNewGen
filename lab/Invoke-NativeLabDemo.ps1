<# Operator-only laboratory actions; never called by the analytical model.
Fixed FreeBSD guest commands, not Windows desktop or authentication automation. #>
[CmdletBinding()]
param(
 [ValidateSet('RunNativeDemo','RunLocalSourceChecks','RunAutomationChecks','RunNOCChecks','RunNativePFChecks','RunExtendedPFChecks','RunNativeAuthChecks','RunValidationSuite','RunInstallerChecks','RunReleaseTrustChecks','RunSupervisorChecks','RunCollectorSourceChecks','RunCollectorAuthChecks','RunIndependentExpiryChecks','RunFactoryPreparation','RunFactoryAssembly','RunFactoryImage','RunFactoryPHPProbe','RunFactoryCryptoProbe','RunFactoryFilesystem','RunFactoryFilesystemResume','RunFactoryExport','RunFactoryExportBuild','RunGatewayChecks','ExitShell','RebootGuest','InspectFirewall','InspectLabTools','InspectPFPreflight','InspectExtendedPFPreflight','InspectExtendedPFState','InspectSecurity','InspectBuild','InspectOfflineSource','InspectOfflinePackages','InspectFactoryMetadata','InspectFactoryFilesystem','InspectFactoryPHPRuntime','InspectFactoryIdentityPermissions','InspectNativeRules','InspectNativeRuntime','CleanupLabAnchor')][string]$Action='RunNativeDemo',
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
 . (Join-Path $PSScriptRoot 'Assert-OwnedLabDisks.ps1')
 Assert-OwnedLabDisks -VM $vm -Root $root
 $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
 if ($adapters.Count -ne 2) { throw 'Unexpected topology.' }
 foreach($name in @('PfsenseLigth-BuildWAN','PfsenseLigth-TestLAN')) { if (@($adapters | Where-Object SwitchName -eq $name).Count -ne 1 -or (Get-VMSwitch -Name $name -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Offline isolation required.' } }
 $snapshotId=[Guid]::NewGuid().ToString('N')
 & (Join-Path $PSScriptRoot 'Invoke-LabMenu.ps1') -RunId $snapshotId -Action Snapshot
 $snapshot=Get-Content -LiteralPath (Join-Path $root ('artifacts\lab-setup\'+$snapshotId+'.json')) -Raw | ConvertFrom-Json
 if ($snapshot.status -ne 'captured' -or $snapshot.frameSha256 -ne $ExpectedFrameSha256) { throw 'Guest frame changed; inspect before retry.' }
 if($Action -eq 'InspectExtendedPFState'){
  # Preserve evidence before the operator elects to reboot the isolated guest.
  # Read-only: no attempt to reconstruct lost ownership or flush foreign rules.
  $body='printf "EXT_ROOT_FILTER_SHA256 "; /sbin/pfctl -sr | /sbin/sha256 -q; printf "EXT_ROOT_NAT_SHA256 "; /sbin/pfctl -sn | /sbin/sha256 -q; /sbin/pfctl -sr | /usr/bin/grep "Default deny rule"; printf "EXT_FILTER_CHILDREN\n"; /sbin/pfctl -a userrules -s Anchors; printf "EXT_NAT_CHILDREN\n"; /sbin/pfctl -a natearly -s Anchors; printf "EXT_TAPS\n"; for i in $(/sbin/ifconfig -l); do case "$i" in tap[0-9]*) /sbin/ifconfig "$i" | /usr/bin/head -n 1;; esac; done; printf "EXT_READONLY_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }elseif($Action -eq 'InspectExtendedPFPreflight'){
  # Read-only: absent hooks remain absent; the harness must refuse them.
  $command='/sbin/pfctl -sr | /usr/bin/grep "^anchor "; /sbin/pfctl -sn | /usr/bin/grep "^nat-anchor "; /sbin/sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding; /sbin/ifconfig -l'
 }elseif($Action -eq 'InspectFactoryIdentityPermissions'){
  # Fixed, read-only inspection of the sealed 5a image staging tree. Never
  # display XML contents, credentials, private keys, or active configuration.
  $body='d=/root/artex-image-stage-843130278; printf "FACTORY_SAFE_WRITE_SOURCE\n"; /usr/bin/grep -n -A 55 "^function safe_write_file" "$d/etc/inc/util.inc" "$d/etc/inc/functions.inc" | /usr/bin/head -n 80; printf "FACTORY_IDENTITY_PERMISSIONS\n"; /usr/bin/stat -f "%N %u %Lp %l %z" "$d/cf" "$d/cf/conf" "$d/cf/conf/config.xml" "$d/conf.default/config.xml"; printf "FACTORY_IDENTITY_PERMISSIONS_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }elseif($Action -eq 'InspectFactoryPHPRuntime'){
  $command='/usr/bin/sed -n "1,180p" /root/artex-image-stage-3405673155/etc/rc.php_ini_setup; /bin/ls -l /root/artex-image-stage-3405673155/var/run/ld-elf.so.hints /root/artex-image-stage-3405673155/usr/local/etc/php.ini'
 }else{
 if ($Action -eq 'InspectBuild') { $command='/bin/df -h /; /sbin/mount | /usr/bin/head -n 3; /bin/ls -l /usr/sbin/makefs /usr/bin/mkimg /usr/sbin/chroot; /usr/bin/grep -E "url|mirror_type" /usr/local/etc/pkg/repos/pfSense.conf' } elseif ($Action -eq 'InspectSecurity') { $command='/bin/cat /etc/version; /usr/bin/uname -K; /usr/bin/grep -nE "ssl_early_data|^[[:space:]]*include[[:space:]]" /var/etc/nginx-webConfigurator.conf /usr/local/etc/nginx/mime.types /usr/local/etc/nginx/fastcgi_params; /usr/local/sbin/nginx -t -c /var/etc/nginx-webConfigurator.conf; /usr/local/bin/php -v | /usr/bin/head -n 1; /usr/local/sbin/nginx -v; /usr/bin/openssl version; /usr/local/sbin/pkg query "%n %v" | /usr/bin/grep -E "^(pfSense-base|pfSense-kernel|php|nginx|openssl|suricata|snort|curl|libxml2|expat) "' } elseif ($Action -eq 'CleanupLabAnchor') { $command='/sbin/pfctl -a userrules/artex_lab -F rules && /sbin/pfctl -a userrules/artex_lab -t AI_SUSPECT_SOURCES -T kill && /sbin/pfctl -a userrules/artex_lab -t AI_SUSPECT_DESTS -T kill' } elseif ($Action -eq 'ExitShell') { $command='exit' } elseif ($Action -eq 'RebootGuest') { $command='/sbin/shutdown -r now' } elseif ($Action -eq 'InspectFirewall') { $command='/sbin/pfctl -sr | /usr/bin/grep anchor; /sbin/sysctl kern.features.vimage; /sbin/ifconfig -C' } elseif ($Action -eq 'InspectPFPreflight') { $command='/bin/ls -ld /var /var/run /var/run/pfsense-ligth-labpf.lock; /sbin/pfctl -a userrules/artex_lab -sr; /sbin/pfctl -a userrules/artex_lab -s Tables; /sbin/pfctl -a userrules/artex_lab -t AI_SUSPECT_SOURCES -T show; /sbin/pfctl -a userrules/artex_lab -t AI_SUSPECT_DESTS -T show' } elseif ($Action -eq 'InspectLabTools') { $command='/bin/ls -ld /sbin/ifconfig /usr/sbin/jail /usr/sbin/jexec /usr/sbin/jls /sbin/ping /sbin/sysctl /sbin/kldload /boot/kernel/if_epair.ko' } else {
  if($Action -notin @('RunFactoryPreparation','RunFactoryAssembly','RunFactoryImage','RunFactoryPHPProbe','RunFactoryCryptoProbe','RunFactoryFilesystem','RunFactoryFilesystemResume','RunFactoryExport','RunFactoryExportBuild','InspectFactoryMetadata','InspectFactoryFilesystem')){
  $build=Get-Content -LiteralPath (Join-Path $root 'artifacts\native\latest-build.json') -Raw | ConvertFrom-Json
  if ($build.status -ne 'built' -or $build.relativeDirectory -notmatch '^artifacts[\\/]native[\\/][a-f0-9]{32}$' -or $build.freebsdSha256 -notmatch '^[a-f0-9]{64}$' -or $build.manifestSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Invalid native build record.' }
  $image=Join-Path (Join-Path $root $build.relativeDirectory) 'pfsense-ligth-native-data.iso'
  $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
  if ($dvd.Count -ne 1 -or $dvd[0].Path -ne $image -or (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant() -ne $build.isoSha256) { throw 'Unexpected native media.' }
  $body=@'
set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); d=/usr/local/share/pfsense-ligth-lab; if mount_cd9660 -o ro /dev/cd0 "$m"; then trap "umount \"$m\" && rmdir \"$m\"" EXIT; else rmdir "$m"; exit 70; fi; [ "$(sha256 -q "$m/manifest.json")" = "__MANIFEST__" ] || exit 71; [ "$(sha256 -q "$m/agent")" = "__AGENT__" ] || exit 72; if [ -L "$d" ]; then exit 73; fi; if [ -e "$d" ]; then [ -d "$d" ] && [ "$(stat -f %u "$d")" = 0 ] && [ "$(stat -f %Lp "$d")" = 755 ] || exit 74; else install -d -m 0755 -o root -g wheel "$d"; fi; for f in agent policy.json eveconf.json eve.jsonl; do if [ -L "$d/$f" ]; then exit 75; fi; install -m 0444 -o root -g wheel "$m/$f" "$d/$f"; done; chmod 0555 "$d/agent"; printf "NATIVE_LAB_RESULT\n"; env GOMEMLIMIT=64MiB su -m nobody -c "$d/agent -config $d/policy.json -source-config $d/eveconf.json -input $d/eve.jsonl -lab-envelopes -lab-retime -analysis fixture -compact"; umount "$m"; rmdir "$m"; trap - EXIT
'@
  $body=$body.Replace('__MANIFEST__',$build.manifestSha256).Replace('__AGENT__',$build.freebsdSha256)
  if ($Action -eq 'RunGatewayChecks') {
   $body='set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); if mount_cd9660 -o ro /dev/cd0 "$m"; then trap "umount \"$m\" && rmdir \"$m\"" EXIT; else rmdir "$m"; exit 70; fi; [ "$(sha256 -q "$m/manifest.json")" = "'+$build.manifestSha256+'" ] || exit 71; for f in artex_noc.php artex_noc_api.php artex_noc.inc artex_noc.priv.inc tests/gateway_test.php; do /usr/local/bin/php -l "$m/source/pfsense/$f"; done; /usr/local/bin/php "$m/source/pfsense/tests/gateway_test.php"; umount "$m"; rmdir "$m"; trap - EXIT'
  }
  if ($Action -in @('RunNOCChecks','RunNativePFChecks','RunExtendedPFChecks','RunNativeAuthChecks','RunCollectorSourceChecks','RunCollectorAuthChecks','RunIndependentExpiryChecks')) {
   $body='set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); mount_cd9660 -o ro /dev/cd0 "$m" || exit 70; trap "umount \"$m\" && rmdir \"$m\"" EXIT; [ "$(sha256 -q "$m/manifest.json")" = "'+$build.manifestSha256+'" ] || exit 71; [ "$(sha256 -q "$m/pfenforce")" = "'+$build.pfEnforceSha256+'" ] || exit 72; d=/usr/local/share/pfsense-ligth-lab; [ ! -L "$d" ] && [ -d "$d" ] && [ "$(stat -f %u "$d")" = 0 ] && [ "$(stat -f %Lp "$d")" = 755 ] || exit 73; for f in pfenforce policy.json eveconf.json eve.jsonl; do [ ! -L "$d/$f" ] || exit 74; install -m 0444 -o root -g wheel "$m/$f" "$d/$f"; done; chmod 0555 "$d/pfenforce"; printf "NOC_PF_LAB_RESULT\n"; env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest; umount "$m"; rmdir "$m"; trap - EXIT'
  }
  if ($Action -eq 'RunExtendedPFChecks') {
   if($build.pfEnforceSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Missing extended PF verifier hash.'}
   # The binary owns fresh TAPs and random empty children under existing PF
   # hooks, refuses foreign rules, and retains TAPs if cleanup cannot be proved.
   # It tests SYN/SYNACK translation only, not an established upload/session.
   $body=$body.Replace('printf "NOC_PF_LAB_RESULT\n"; env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest;', 'printf "EXTENDED_PF_LAB_RESULT\n"; env GOMEMLIMIT=64MiB "$d/pfenforce" --extended-pf-selftest;')
   if($body.IndexOf('--extended-pf-selftest') -lt 0){throw 'Extended PF verification command not present.'}
  }
  if ($Action -eq 'RunNativePFChecks') {
   $body='set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); mount_cd9660 -o ro /dev/cd0 "$m" || exit 70; trap "umount \"$m\" && rmdir \"$m\"" EXIT; [ "$(sha256 -q "$m/manifest.json")" = "'+$build.manifestSha256+'" ] || exit 71; /bin/sh "$m/source/pfsense/tests/run-native-pf.sh"'
  }
  if($Action -eq 'RunCollectorSourceChecks'){
   $body=$body.Replace('env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest;', '/bin/sh "$m/source/pfsense/tests/check-collector-source.sh";')
  }
  if($Action -eq 'RunCollectorAuthChecks'){
   $body=$body.Replace('env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest;', '/usr/local/bin/php "$m/source/pfsense/install-lab.php"; /bin/sh "$m/source/pfsense/tests/check-collector-source.sh"; /bin/sh "$m/source/pfsense/tests/run-native-lab.sh"; printf "COLLECTOR_AND_AUTH_PASSED\n";')
  }
  if($Action -eq 'RunIndependentExpiryChecks'){
   $body=$body.Replace('env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest;', '/bin/sh "$m/source/pfsense/tests/check-independent-expiry.sh";')
  }
  if ($Action -in @('RunValidationSuite','RunInstallerChecks','RunReleaseTrustChecks','RunSupervisorChecks')) {
   $testScript=if($Action -eq 'RunInstallerChecks'){'run-installer-checks.sh'}elseif($Action -eq 'RunReleaseTrustChecks'){'check-release-trust.sh'}elseif($Action -eq 'RunSupervisorChecks'){'check-supervisor.sh'}else{'run-validation-suite.sh'}
   $body='set -eu; m=$(mktemp -d /tmp/pfsense-ligth-media.XXXXXX); mount_cd9660 -o ro /dev/cd0 "$m" || exit 70; trap "umount \"$m\" && rmdir \"$m\"" EXIT; [ "$(sha256 -q "$m/manifest.json")" = "'+$build.manifestSha256+'" ] || exit 71; /bin/sh "$m/source/pfsense/tests/'+$testScript+'"'
  }
  if ($Action -eq 'RunNativeAuthChecks') {
   $body=$body.Replace('env GOMEMLIMIT=64MiB "$d/pfenforce" --noc-selftest;', '/usr/local/bin/php "$m/source/pfsense/install-lab.php"; /bin/sh -n "$m/source/pfsense/tests/run-native-lab.sh"; /bin/sh "$m/source/pfsense/tests/run-native-lab.sh";')
  }
  if ($Action -in @('RunLocalSourceChecks','RunAutomationChecks')) {
   if ($build.localCheckSha256 -notmatch '^[a-f0-9]{64}$' -or $build.localTestsSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Missing local source laboratory hashes.' }
   $checks='[ "$(sha256 -q "$m/localcheck")" = "'+$build.localCheckSha256+'" ] || exit 76; [ "$(sha256 -q "$m/localtests")" = "'+$build.localTestsSha256+'" ] || exit 77; '
   $body=$body.Replace('for f in agent policy.json eveconf.json eve.jsonl;', $checks+'for f in agent policy.json eveconf.json eve.jsonl localcheck localtests;')
   $start=$body.IndexOf('chmod 0555 "$d/agent";')
   if ($start -lt 0) { throw 'Unexpected fixed guest template.' }
   $body=$body.Substring(0,$start)+'chmod 0555 "$d/agent" "$d/localcheck" "$d/localtests"; t=$(mktemp -d "$d/testtmp.XXXXXX"); printf "LOCAL_SOURCE_UNIT_RESULT\n"; env TMPDIR="$t" "$d/localtests" -test.v; rmdir "$t"; printf "LOCAL_SOURCE_LAB_RESULT\n"; "$d/localcheck"; umount "$m"; rmdir "$m"; trap - EXIT'
   if ($Action -eq 'RunAutomationChecks') {
    if ($build.pfEnforceSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Missing PF laboratory verifier hash.' }
    $check='[ "$(sha256 -q "$m/pfenforce")" = "'+$build.pfEnforceSha256+'" ] || exit 78; '
   $body=$body.Replace('for f in agent policy.json eveconf.json eve.jsonl localcheck localtests;', $check+'for f in agent policy.json eveconf.json eve.jsonl localcheck localtests pfenforce;')
   $body=$body.Replace('chmod 0555 "$d/agent" "$d/localcheck" "$d/localtests";', 'chmod 0555 "$d/agent" "$d/localcheck" "$d/localtests" "$d/pfenforce";')
   $body=$body.Replace('"$d/localcheck"; umount', '"$d/localcheck"; printf "PF_AUTOMATION_LAB_RESULT\n"; "$d/pfenforce"; umount')
   }
  }
  if ($Action -eq 'RunAutomationChecks' -and ($body.IndexOf('PF_AUTOMATION_LAB_RESULT') -lt 0 -or $body.IndexOf($build.pfEnforceSha256) -lt 0)) { throw 'PF verification command not present.' }
  $command='/bin/sh -c '+[char]39+$body.Trim()+[char]39
  }
 }
 if ($Action -eq 'InspectNativeRules') { $command='/sbin/pfctl -sr | /usr/bin/grep -E "ARTEX|AI_" | /usr/bin/head -n 8' }
 if ($Action -eq 'InspectNativeRuntime') { $command='printf "%s" "{\"operation\":\"sync\"}" | /usr/bin/time -p /usr/local/bin/php /usr/local/pkg/artex_pf.php; /sbin/pfctl -t AI_SUSPECT_SOURCES -T show; /sbin/pfctl -t AI_SUSPECT_DESTS -T show' }
 if ($Action -eq 'InspectNativeRuntime') { $command='/bin/sh -c '+[char]39+$command+[char]39 }
 if ($Action -eq 'InspectOfflineSource') {
  $body='set -eu; printf "OFFLINE_SOURCE_INSPECTION\n"; /bin/df -h /; for d in /conf /cf /cf/conf /conf.default; do if [ -e "$d" ] || [ -L "$d" ]; then /bin/ls -ld "$d"; fi; done; for f in /conf.default/config.xml /etc/fstab /boot/gptboot /boot/pmbr /usr/sbin/makefs /usr/bin/mkimg; do if [ -f "$f" ] && [ ! -L "$f" ]; then /usr/bin/stat -f "%N %u %Lp %l %z" "$f"; /sbin/sha256 -q "$f"; fi; done; /bin/cat /etc/fstab; /usr/bin/du -skx /bin /sbin /etc /lib /usr /boot /var; /usr/bin/grep -n -A 3 -B 3 "system_do_shell_commands(1)" /etc/rc /etc/rc.bootup /etc/rc.initial || true; printf "OFFLINE_INSPECTION_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }
 if($Action -eq 'InspectFactoryFilesystem'){
  $body='set -eu; printf "FACTORY_FILESYSTEM_INSPECTION\n"; d=$(ls -td /root/artex-ufs-build-*/ | head -n 1); d=${d%/}; printf "%s\n" "$d" | grep -Eq "^/root/artex-ufs-build-[0-9]{1,12}$" || exit 70; f="$d/rootfs.ufs"; [ -f "$f" ] && [ ! -L "$f" ] || exit 71; stat -f "%N %z %u %Lp" "$f"; mdconfig -l -v; u=$(mdconfig -a -t vnode -f "$f" -o readonly); case "$u" in md[0-9]*) ;; *) exit 72;; esac; mdconfig -l -v -u "${u#md}"; mdconfig -d -u "${u#md}"; gpart list da1 | grep -E "Geom name|Name:|Mediasize:|rawuuid:|type:"; printf "FACTORY_FILESYSTEM_INSPECTION_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }
 if ($Action -eq 'InspectOfflinePackages') {
  $body='set -eu; printf "PACKAGE_FILE_FORMAT\n"; /usr/local/sbin/pkg query -a "%Fp|%Fs" | /usr/bin/head -n 5; t=$(mktemp /root/.artex-pkgcheck.XXXXXXXX); chmod 0600 "$t"; s=0; /usr/local/sbin/pkg check -s -a >"$t" 2>&1 || s=$?; printf "PACKAGE_CHECK_STATUS=%s LINES=" "$s"; /usr/bin/wc -l <"$t"; /usr/bin/head -n 10 "$t"; rm "$t"; printf "PACKAGE_INSPECTION_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }
 if ($Action -in @('RunFactoryPreparation','RunFactoryAssembly','RunFactoryImage','RunFactoryPHPProbe','RunFactoryCryptoProbe','RunFactoryFilesystem','RunFactoryFilesystemResume','RunFactoryExport','RunFactoryExportBuild')) {
  $tools=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-tools.json') -Raw|ConvertFrom-Json
  if($tools.relativeDirectory -notmatch '^artifacts[\\/]offline[\\/]tools-[a-f0-9]{32}$' -or $tools.isoSha256 -notmatch '^[a-f0-9]{64}$'){throw 'Factory tools media record required'}
  $image=Join-Path (Join-Path $root $tools.relativeDirectory) 'factory-tools.iso'
  $dvd=@(Get-VMDvdDrive -VM $vm)
  if($dvd.Count -ne 1 -or $dvd[0].Path -ne $image -or (Get-FileHash -LiteralPath $image).Hash.ToLowerInvariant() -ne $tools.isoSha256){throw 'Factory tools media changed'}
  foreach($hash in @($tools.manifestSha256,$tools.builderSha256,$tools.nativeTestsSha256,$tools.identityTestsSha256)){if($hash -notmatch '^[a-f0-9]{64}$'){throw 'Factory tools hashes required'}}
  $body='set -eu; m=$(mktemp -d /root/artex-factory-tools.XXXXXXXX); mount_cd9660 -o ro /dev/cd0 "$m" || exit 70; trap "umount \"$m\" && rmdir \"$m\"" EXIT; [ "$(sha256 -q "$m/manifest.json")" = "'+$tools.manifestSha256+'" ] || exit 71; [ "$(sha256 -q "$m/imagebuild")" = "'+$tools.builderSha256+'" ] || exit 72; [ "$(sha256 -q "$m/imagetests")" = "'+$tools.nativeTestsSha256+'" ] || exit 73; [ "$(sha256 -q "$m/identitytests")" = "'+$tools.identityTestsSha256+'" ] || exit 74; printf "FACTORY_NATIVE_TESTS\n"; env GOMEMLIMIT=192MiB ARTEX_ISOLATED_LAB=1 "$m/imagetests" -test.v; env GOMEMLIMIT=192MiB "$m/identitytests" -test.v; printf "FACTORY_TREE_PREPARATION\n"; env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree'
  if($Action -in @('RunFactoryAssembly','RunFactoryImage')){
   $tree=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\verified-tree.json') -Raw|ConvertFrom-Json
   if($tree.directory -notmatch '^/root/artex-factory-[0-9]{1,12}$' -or $tree.failures -ne 0 -or $tree.treeSha256 -notmatch '^[a-f0-9]{64}$' -or $tree.imageCreated -ne $false){throw 'Verified laboratory seed required'}
   $option=if($Action -eq 'RunFactoryImage'){'--build-lab-image'}else{'--assemble-lab-tree'}
   $body=$body.Replace('"$m/imagebuild" --prepare-tree','"$m/imagebuild" '+$option+' '+$tree.directory)
  }
  if($Action -eq 'RunFactoryPHPProbe'){
   $body=$body.Replace('env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree','d=$(ls -td /root/artex-image-stage-*/ | head -n 1); d=${d%/}; env GOMEMLIMIT=192MiB "$m/imagebuild" --probe-lab-php "$d"')
  }
  if($Action -eq 'RunFactoryCryptoProbe'){
   $target=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\active-image-build.json') -Raw|ConvertFrom-Json
   if($target.buildId -notmatch '^[a-f0-9]{32}$' -or $target.productionApproved -ne $false){throw 'Pinned laboratory image build required'}
   $body=$body.Replace('env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree','env GOMEMLIMIT=192MiB "$m/imagebuild" --probe-lab-crypto-build '+$target.buildId)
  }
  if($Action -in @('RunFactoryFilesystem','RunFactoryFilesystemResume')){
   $assembled=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\assembled-tree.json') -Raw|ConvertFrom-Json
   if($assembled.directory -notmatch '^/root/artex-image-stage-[0-9]{1,12}$' -or $assembled.treeSha256 -notmatch '^[a-f0-9]{64}$' -or $assembled.productionApproved -ne $false){throw 'Sealed laboratory tree required'}
   $body=$body.Replace('env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree','env GOMEMLIMIT=192MiB "$m/imagebuild" --make-lab-filesystem '+$assembled.directory)
   if($Action -eq 'RunFactoryFilesystemResume'){
    $pending=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\pending-filesystem.json') -Raw|ConvertFrom-Json
    if($pending.directory -notmatch '^/root/artex-ufs-build-[0-9]{1,12}$' -or $pending.productionApproved -ne $false){throw 'Private pending filesystem record required'}
    $body=$body.Replace('--make-lab-filesystem '+$assembled.directory,'--resume-lab-filesystem '+$assembled.directory+' '+$pending.directory)
   }
  }
  if($Action -eq 'RunFactoryExport'){
   $assembled=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\assembled-tree.json') -Raw|ConvertFrom-Json
   $exchange=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-exchange.json') -Raw|ConvertFrom-Json
   if($assembled.directory -notmatch '^/root/artex-image-stage-[0-9]{1,12}$' -or $assembled.productionApproved -ne $false -or $exchange.exchangeId -notmatch '^[a-f0-9]{32}$' -or $exchange.productionApproved -ne $false){throw 'Recorded factory tree and exchange required'}
   $uuid=([guid]$exchange.partitionGuid).ToString().ToLowerInvariant()
   $body=$body.Replace('ARTEX_ISOLATED_LAB=1','ARTEX_ISOLATED_LAB=1 ARTEX_EXCHANGE_PARTITION_UUID='+$uuid)
   $body=$body.Replace('env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree','env GOMEMLIMIT=192MiB "$m/imagebuild" --export-lab-filesystem '+$assembled.directory+' '+$exchange.exchangeId+' '+$uuid)
  }
  if($Action -eq 'RunFactoryExportBuild'){
   $target=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\active-image-build.json') -Raw|ConvertFrom-Json
   $exchange=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\latest-exchange.json') -Raw|ConvertFrom-Json
   if($target.buildId -notmatch '^[a-f0-9]{32}$' -or $target.productionApproved -ne $false -or $exchange.exchangeId -notmatch '^[a-f0-9]{32}$' -or $exchange.productionApproved -ne $false){throw 'Pinned image build and exchange required'}
   $uuid=([guid]$exchange.partitionGuid).ToString().ToLowerInvariant()
   $body=$body.Replace('ARTEX_ISOLATED_LAB=1','ARTEX_ISOLATED_LAB=1 ARTEX_EXCHANGE_PARTITION_UUID='+$uuid)
   $body=$body.Replace('env GOMEMLIMIT=192MiB "$m/imagebuild" --prepare-tree','env GOMEMLIMIT=192MiB "$m/imagebuild" --export-lab-build '+$target.buildId+' '+$exchange.exchangeId+' '+$uuid)
  }
  $body=$body.Replace('printf "FACTORY_TREE_PREPARATION\n";','/bin/sh -n "$m/source/offline/firstboot-gate.sh"; printf "FACTORY_TREE_PREPARATION\n";')
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }
 if($Action -eq 'InspectFactoryMetadata'){
  $assembled=Get-Content -LiteralPath (Join-Path $root 'artifacts\offline\assembled-tree.json') -Raw|ConvertFrom-Json
  if($assembled.directory -notmatch '^/root/artex-image-stage-[0-9]{1,12}$'){throw 'Recorded factory stage required'}
  $body='set -eu; d='+$assembled.directory+'; printf "IMAGE_COMPRESSED_RAW_TREE_SHA256\n"; tr "," "\n" < "$d.filesystem.json" | grep -E "imageSha256|compressedSha256|treeSha256" | sed -E "s/^.*://;s/[^a-f0-9]//g" | tr "a-f" "A-F" | fold -w 16; printf "SEALED_FACTORY_TREE_DIGEST\n"; tr "," "\n" < "$d.assembled.json" | grep "treeSha256" | sed -E "s/^.*://;s/[^a-f0-9]//g" | tr "a-f" "A-F" | fold -w 16; printf "FACTORY_DIGESTS_DONE\n"'
  $command='/bin/sh -c '+[char]39+$body+[char]39
 }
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
