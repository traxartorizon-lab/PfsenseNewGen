<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Fixed root/CLI adapter, invoked only by the early image initializer. */
declare(strict_types=1);
if(PHP_SAPI!=='cli' || !function_exists('posix_geteuid') || posix_geteuid()!==0 || $argc!==1){exit(77);}
umask(0077);
ini_set('display_errors','0');ini_set('log_errors','0');
$phase='imports';$finished=false;ob_start();
register_shutdown_function(static function()use(&$phase,&$finished):void{
    if(!$finished){while(ob_get_level()>0){ob_end_clean();}fwrite(STDERR,"image_identity_configuration_refused:".$phase."\n");}
});
try{
    require_once('/etc/inc/config.inc');
    require_once('/etc/inc/functions.inc');
    require_once('/usr/local/pkg/artex_image_config.inc');
    $phase='request';
    $raw=file_get_contents('php://stdin',false,null,0,16385);
    if($raw===false || strlen($raw)>16384){throw new RuntimeException();}
    $request=json_decode($raw,true,8,JSON_THROW_ON_ERROR);
    if(!is_array($request)){throw new RuntimeException();}
    $phase='lock';
    $lock=lock('config',LOCK_EX);
    if(!isset($lock) || $lock===false){throw new RuntimeException();}
    try{
        $phase='read';
        $path=g_get('cf_conf_path').'/config.xml';
        $st=lstat($path);
        if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || ($st['mode']&07777)!==0600 || $st['nlink']!==1){throw new RuntimeException();}
        $config=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($config)){throw new RuntimeException();}
        $phase='transform';
        $config=artex_image_transform($config,$request);
        $config['revision']=['time'=>time(),'description'=>'Unique installation identity initialized','username'=>'Local image initializer'];
        $phase='write';
        if(!safe_write_file($path,dump_xml_config($config,g_get('xml_rootobj')))){throw new RuntimeException();}
        $phase='permissions';
        clearstatcache(true,$path);
        $st=lstat($path);
        if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || $st['nlink']!==1 || !chmod($path,0600)){throw new RuntimeException();}
        clearstatcache(true,$path);
        $st=lstat($path);
        if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || ($st['mode']&07777)!==0600 || $st['nlink']!==1){throw new RuntimeException();}
        unlink_if_exists(g_get('tmp_path').'/config.cache');
        $phase='readback';
        $readback=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($readback) || !password_verify($request['password'],$readback['system']['user'][0]['bcrypt-hash']??'') ||
            ($readback['cert'][0]['crt']??'')!==base64_encode($request['certificate']) || ($readback['cert'][0]['prv']??'')!==base64_encode($request['privateKey']) ||
            isset($readback['installedpackages']['arteximage']) || isset($readback['system']['earlyshellcmd'])){throw new RuntimeException();}
    }finally{unlock($lock);}
    while(ob_get_level()>0){ob_end_clean();}
    echo json_encode(['ok'=>true,'certificateSha256'=>$request['certificateSha256']],JSON_THROW_ON_ERROR)."\n";
    $finished=true;
}catch(Throwable $e){$finished=true;while(ob_get_level()>0){ob_end_clean();}fwrite(STDERR,"image_identity_configuration_refused:".$phase."\n");exit(1);}
