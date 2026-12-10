<?php
/* SPDX-License-Identifier: AGPL-3.0-only
 * Prepare an active configuration from the verified stock factory template. */
declare(strict_types=1);
function artex_image_factory(array $factory,array $metadata):array {
    if(($metadata['schemaVersion']??null)!==1 || ($metadata['edition']??null)!=='CE' || ($metadata['version']??null)!=='2.9.2' ||
        ($metadata['labOnly']??null)!==true || !in_array($metadata['profile']??null,['light','high'],true) ||
        !is_string($metadata['buildId']??null) || !preg_match('/^[a-f0-9]{32}$/D',$metadata['buildId']) ||
        !is_string($metadata['sourceSha256']??null) || !preg_match('/^[a-f0-9]{64}$/D',$metadata['sourceSha256'])){throw new RuntimeException('invalid_image_metadata');}
    $users=$factory['system']['user']??null;
    if(!is_array($users) || count($users)!==1 || ($users[0]['name']??null)!=='admin' || (string)($users[0]['uid']??'')!=='0' ||
        !empty($factory['cert']) || !empty($factory['ca']) || !empty($factory['crl']) || !empty($factory['system']['earlyshellcmd']) || !empty($factory['system']['shellcmd'])){throw new RuntimeException('stock_factory_template_required');}
    foreach(['wan','lan'] as $role){
        if(!is_array($factory['interfaces'][$role]??null)){throw new RuntimeException('factory_interfaces_required');}
        $factory['interfaces'][$role]['if']='';
        $factory['interfaces'][$role]['disabled']='';
        unset($factory['interfaces'][$role]['spoofmac']);
    }
    unset($factory['system']['enablesshd']);
    $factory['system']['user'][0]['bcrypt-hash']='*';
    unset($factory['system']['user'][0]['password']);
    if(!isset($factory['installedpackages']) || $factory['installedpackages']===''){$factory['installedpackages']=[];}
    if(!is_array($factory['installedpackages'])){throw new RuntimeException('factory_package_container_invalid');}
    $factory['system']['earlyshellcmd']='/usr/local/libexec/artex-firstboot --initialize';
    $factory['installedpackages']['arteximage']=['buildid'=>$metadata['buildId']];
    return $factory;
}
