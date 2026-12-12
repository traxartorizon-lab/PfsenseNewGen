<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Verifies an identity applied before an interrupted commit without rewriting
 * config.xml. Vendor imports may refresh their configuration cache. */
declare(strict_types=1);
if(PHP_SAPI!=='cli' || !function_exists('posix_geteuid') || posix_geteuid()!==0 || $argc!==1){exit(77);}
ini_set('display_errors','0');ini_set('log_errors','0');
$finished=false;
ob_start();
register_shutdown_function(static function()use(&$finished):void{
    if(!$finished){while(ob_get_level()>0){ob_end_clean();}fwrite(STDERR,"image_identity_configuration_refused:recover\n");}
});
try{
    require_once('/etc/inc/config.inc');
    require_once('/etc/inc/functions.inc');
    $raw=file_get_contents('php://stdin',false,null,0,4097);
    if($raw===false || strlen($raw)>4096){throw new RuntimeException();}
    $request=json_decode($raw,true,8,JSON_THROW_ON_ERROR);
    $keys=['buildId','profile','wan','lan','password','certificateSha256'];
    if(!is_array($request) || array_keys($request)!==$keys){throw new RuntimeException();}
    foreach($request as $value){if(!is_string($value)){throw new RuntimeException();}}
    // The fixed Go producer emits canonical JSON. Re-encoding also rejects
    // duplicate keys before the decoded object can conceal them.
    if(trim($raw)!==json_encode($request,JSON_THROW_ON_ERROR) ||
        !preg_match('/^[a-f0-9]{32}$/D',$request['buildId']) || !in_array($request['profile'],['light','high'],true) ||
        !preg_match('/^[A-Za-z0-9_-]{43}$/D',$request['password']) || !preg_match('/^[a-f0-9]{64}$/D',$request['certificateSha256'])){throw new RuntimeException();}
    foreach(['wan','lan'] as $role){if(!preg_match('/^[A-Za-z][A-Za-z0-9_.]{0,31}$/D',$request[$role])){throw new RuntimeException();}}
    if($request['wan']===$request['lan']){throw new RuntimeException();}
    $secret=base64_decode(strtr($request['password'],'-_','+/').'=',true);
    if($secret===false || strlen($secret)!==32 || $secret===str_repeat("\0",32) || rtrim(strtr(base64_encode($secret),'+/','-_'),'=')!==$request['password']){throw new RuntimeException();}
    $lock=lock('config',LOCK_EX);
    if(!isset($lock) || $lock===false){throw new RuntimeException();}
    try{
        $path=g_get('cf_conf_path').'/config.xml';
        $st=lstat($path);
        if($st===false || $st['uid']!==0 || ($st['mode']&0170000)!==0100000 || ($st['mode']&07777)!==0600 || $st['nlink']!==1 || $st['size']<=0 || $st['size']>16777216){throw new RuntimeException();}
        $config=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($config) || !is_array($config['system']??null) || !is_array($config['installedpackages']??null) ||
            array_key_exists('arteximage',$config['installedpackages']) || array_key_exists('earlyshellcmd',$config['system']) ||
            array_key_exists('enablesshd',$config['system'])){throw new RuntimeException();}
        $users=$config['system']['user']??null;
        if(!is_array($users) || array_keys($users)!==[0] || !is_array($users[0]) || ($users[0]['name']??null)!=='admin' ||
            (string)($users[0]['uid']??'')!=='0' || !is_string($users[0]['bcrypt-hash']??null)){throw new RuntimeException();}
        $hash=$users[0]['bcrypt-hash'];$hashInfo=password_get_info($hash);
        if(($hashInfo['algoName']??null)!=='bcrypt' || ($hashInfo['options']['cost']??null)!==12 ||
            !password_verify($request['password'],$hash) || array_key_exists('password',$users[0]) ||
            array_key_exists('md5-hash',$users[0]) || array_key_exists('sha512-hash',$users[0])){throw new RuntimeException();}
        $certs=$config['cert']??null;
        if(!is_array($certs) || array_keys($certs)!==[0] || !is_array($certs[0]) || !is_string($certs[0]['crt']??null) ||
            !is_string($certs[0]['prv']??null) || !is_string($certs[0]['refid']??null) || $certs[0]['refid']==='' || ($certs[0]['type']??null)!=='server' ||
            !empty($config['ca']) || !empty($config['crl'])){throw new RuntimeException();}
        $crt=base64_decode($certs[0]['crt'],true);$prv=base64_decode($certs[0]['prv'],true);
        if($crt===false || $prv===false || base64_encode($crt)!==$certs[0]['crt'] || base64_encode($prv)!==$certs[0]['prv']){throw new RuntimeException();}
        $certificate=openssl_x509_read($crt);$key=openssl_pkey_get_private($prv);
        if($certificate===false || $key===false || !openssl_x509_check_private_key($certificate,$key) ||
            openssl_x509_fingerprint($certificate,'sha256')!==$request['certificateSha256']){throw new RuntimeException();}
        $webgui=$config['system']['webgui']??null;
        if(!is_array($webgui) || ($webgui['protocol']??null)!=='https' || ($webgui['ssl-certref']??null)!==$certs[0]['refid']){throw new RuntimeException();}
        foreach(['wan','lan'] as $role){
            $iface=$config['interfaces'][$role]??null;
            if(!is_array($iface) || ($iface['if']??null)!==$request[$role] || array_key_exists('disabled',$iface) || array_key_exists('spoofmac',$iface)){throw new RuntimeException();}
        }
        if(($config['interfaces']['wan']['ipaddr']??null)!=='dhcp' || ($config['interfaces']['lan']['ipaddr']??null)!=='192.168.1.1' ||
            (string)($config['interfaces']['lan']['subnet']??'')!=='24'){throw new RuntimeException();}
        $artex=$config['installedpackages']['artex']['config']??null;
        if(!is_array($artex) || array_keys($artex)!==[0] || !is_array($artex[0]) ||
            ($artex[0]['enabled']??null)!=='no' || ($artex[0]['profile']??null)!==$request['profile']){throw new RuntimeException();}
    }finally{unlock($lock);}
    while(ob_get_level()>0){ob_end_clean();}
    echo json_encode(['ok'=>true,'certificateSha256'=>$request['certificateSha256']],JSON_THROW_ON_ERROR)."\n";
    $finished=true;
}catch(Throwable $e){
    $finished=true;while(ob_get_level()>0){ob_end_clean();}fwrite(STDERR,"image_identity_configuration_refused:recover\n");exit(1);
}
