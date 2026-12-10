<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Fixed root/CLI adapter, invoked only by the early image initializer. */
declare(strict_types=1);
if(PHP_SAPI!=='cli' || posix_geteuid()!==0 || $argc!==1){exit(77);}
ini_set('display_errors','0');ini_set('log_errors','0');
require_once('/etc/inc/config.inc');
require_once('/etc/inc/functions.inc');
require_once('/usr/local/pkg/artex_image_config.inc');
try{
    $raw=file_get_contents('php://stdin',false,null,0,16385);
    if($raw===false || strlen($raw)>16384){throw new RuntimeException();}
    $request=json_decode($raw,true,8,JSON_THROW_ON_ERROR);
    if(!is_array($request)){throw new RuntimeException();}
    $lock=lock('config',LOCK_EX);
    if(!isset($lock)){throw new RuntimeException();}
    try{
        $path=g_get('cf_conf_path').'/config.xml';
        $st=lstat($path);
        if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || ($st['mode']&07777)!==0600 || $st['nlink']!==1){throw new RuntimeException();}
        $config=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($config)){throw new RuntimeException();}
        $config=artex_image_transform($config,$request);
        $config['revision']=['time'=>time(),'description'=>'Unique installation identity initialized','username'=>'Local image initializer'];
        if(!safe_write_file($path,dump_xml_config($config,g_get('xml_rootobj')))){throw new RuntimeException();}
        unlink_if_exists(g_get('tmp_path').'/config.cache');
        $readback=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($readback) || !password_verify($request['password'],$readback['system']['user'][0]['bcrypt-hash']??'') ||
            ($readback['cert'][0]['crt']??'')!==base64_encode($request['certificate']) || ($readback['cert'][0]['prv']??'')!==base64_encode($request['privateKey']) ||
            isset($readback['installedpackages']['arteximage']) || isset($readback['system']['earlyshellcmd'])){throw new RuntimeException();}
    }finally{unlock($lock);}
    echo json_encode(['ok'=>true,'certificateSha256'=>$request['certificateSha256']],JSON_THROW_ON_ERROR)."\n";
}catch(Throwable $e){fwrite(STDERR,"image_identity_configuration_refused\n");exit(1);}
