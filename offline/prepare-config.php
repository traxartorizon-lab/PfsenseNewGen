<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Executed only inside the freshly reconstructed chroot, never on the source. */
declare(strict_types=1);
if(PHP_SAPI!=='cli' || posix_geteuid()!==0 || $argc!==1){exit(77);}
ini_set('display_errors','0');ini_set('log_errors','0');
try{
    $st=lstat('/etc/artex-build-stage.json');
    if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || ($st['mode']&07777)!==0444 || $st['nlink']!==1 || $st['size']>4096){throw new RuntimeException();}
    $metadata=json_decode(file_get_contents('/etc/artex-build-stage.json'),true,8,JSON_THROW_ON_ERROR);
    require_once('/etc/inc/config.inc');
    require_once('/etc/inc/functions.inc');
    require_once('/usr/local/pkg/artex_factory_config.inc');
    $config=parse_xml_config('/conf.default/config.xml',[g_get('xml_rootobj')]);
    if(!is_array($config)){throw new RuntimeException();}
    $config=artex_image_factory($config,$metadata);
    $target='/cf/conf/config.xml';
    $file=lstat($target);
    if($file===false || $file['uid']!==0 || ($file['mode']&0170000)!==0100000 || ($file['mode']&07777)!==0600 || $file['nlink']!==1){throw new RuntimeException();}
    if(!safe_write_file($target,dump_xml_config($config,g_get('xml_rootobj')))){throw new RuntimeException();}
    $readback=parse_xml_config($target,[g_get('xml_rootobj')]);
    if(!is_array($readback) || ($readback['installedpackages']['arteximage']['buildid']??null)!==$metadata['buildId'] ||
        !array_key_exists('disabled',$readback['interfaces']['wan']??[]) || !array_key_exists('disabled',$readback['interfaces']['lan']??[]) ||
        !empty($readback['cert']) || !empty($readback['system']['enablesshd'])){throw new RuntimeException();}
    echo '{"factoryConfigurationPrepared":true,"interfacesDisabled":true,"privateKeysPresent":false}'."\n";
}catch(Throwable $e){fwrite(STDERR,"fresh_factory_configuration_refused\n");exit(1);}
