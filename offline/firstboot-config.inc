<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Pure transformation. No I/O, commands, logging or network access. */
declare(strict_types=1);
function artex_image_transform(array $config,array $request): array {
    $keys=['buildId','profile','wan','lan','password','certificate','privateKey','certificateSha256'];
    if(array_keys($request)!==$keys){throw new RuntimeException('image_request_refused');}
    foreach($request as $value){if(!is_string($value)){throw new RuntimeException('image_request_refused');}}
    if(!preg_match('/^[a-f0-9]{32}$/D',$request['buildId']) || !in_array($request['profile'],['light','high'],true) ||
        !preg_match('/^[A-Za-z0-9_-]{43}$/D',$request['password']) || !preg_match('/^[a-f0-9]{64}$/D',$request['certificateSha256'])){throw new RuntimeException('image_request_refused');}
    foreach(['wan','lan'] as $role){if(!preg_match('/^[A-Za-z][A-Za-z0-9_.]{0,31}$/D',$request[$role])){throw new RuntimeException('image_interface_refused');}}
    if($request['wan']===$request['lan']){throw new RuntimeException('image_interface_refused');}
    $secret=base64_decode(strtr($request['password'],'-_','+/').'=',true);
    if($secret===false || strlen($secret)!==32 || $secret===str_repeat("\0",32) || rtrim(strtr(base64_encode($secret),'+/','-_'),'=')!==$request['password']){throw new RuntimeException('image_password_refused');}
    $pending=$config['installedpackages']['arteximage']??null;
    $hook='/usr/local/libexec/artex-firstboot --initialize';
    $early=$config['system']['earlyshellcmd']??null;
    if(!is_array($pending) || ($pending['buildid']??null)!==$request['buildId'] ||
        $early!==$hook && $early!==[$hook] || !array_key_exists('disabled',$config['interfaces']['wan']??[]) || !array_key_exists('disabled',$config['interfaces']['lan']??[]) ||
        !empty($config['cert']) || !empty($config['ca']) || !empty($config['crl'])){throw new RuntimeException('image_is_not_pending_factory_configuration');}
    $users=$config['system']['user']??[];
    if(!is_array($users) || count($users)!==1 || ($users[0]['name']??null)!=='admin' || (string)($users[0]['uid']??'')!=='0'){throw new RuntimeException('factory_admin_required');}
    $certificate=openssl_x509_read($request['certificate']);
    $key=openssl_pkey_get_private($request['privateKey']);
    if($certificate===false || $key===false || !openssl_x509_check_private_key($certificate,$key) ||
        openssl_x509_fingerprint($certificate,'sha256')!==$request['certificateSha256']){throw new RuntimeException('image_certificate_refused');}
    $password=password_hash($request['password'],PASSWORD_BCRYPT,['cost'=>12]);
    if(!is_string($password) || !password_verify($request['password'],$password)){throw new RuntimeException('image_password_unavailable');}
    unset($users[0]['password'],$users[0]['md5-hash'],$users[0]['sha512-hash']);
    $users[0]['bcrypt-hash']=$password;
    $config['system']['user']=$users;
    $ref=uniqid();
    $config['cert']=[['refid'=>$ref,'descr'=>'Installation-specific webConfigurator certificate','type'=>'server','crt'=>base64_encode($request['certificate']),'prv'=>base64_encode($request['privateKey'])]];
    if(!isset($config['system']['webgui']) || $config['system']['webgui']===''){$config['system']['webgui']=[];}
    if(!is_array($config['system']['webgui'])){throw new RuntimeException('factory_webgui_container_invalid');}
    $config['system']['webgui']['protocol']='https';
    $config['system']['webgui']['ssl-certref']=$ref;
    unset($config['system']['enablesshd'],$config['system']['earlyshellcmd'],$config['installedpackages']['arteximage']);
    foreach(['wan','lan'] as $role){$config['interfaces'][$role]['if']=$request[$role];unset($config['interfaces'][$role]['disabled'],$config['interfaces'][$role]['spoofmac']);}
    $config['interfaces']['wan']['ipaddr']='dhcp';
    $config['interfaces']['lan']['ipaddr']='192.168.1.1';
    $config['interfaces']['lan']['subnet']='24';
    // Laboratory images cannot silently enable an unapproved analysis release.
    $config['installedpackages']['artex']['config']=[['enabled'=>'no','profile'=>$request['profile']]];
    return $config;
}
