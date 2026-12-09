<?php
/* Fixed root-only export of non-secret runtime policy. Never export config.xml. */
declare(strict_types=1);
if (PHP_SAPI!=='cli' || posix_geteuid()!==0 || $argc!==1) {exit(77);}
ini_set('display_errors','0');
require_once('/etc/inc/config.inc');
require_once('/etc/inc/functions.inc');
require_once('/etc/inc/interfaces.inc');
try {
    $interfaces=config_get_path('interfaces',[]);
    $settings=config_get_path('installedpackages/artex/config/0',[]);
    $internal=[];$wan=[];$wanMap=[];$lans=[];$protected=[];$dns=[];
    foreach($interfaces as $name=>$interface){
        if(!is_string($name) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,31}$/D',$name) || !is_array($interface)){throw new RuntimeException();}
        if(isset($interface['disabled'])){continue;}
        $gateway=$interface['gateway']??'';
        $external=$name==='wan' || $name!=='lan' && (!in_array($gateway,['','none'],true) || in_array($interface['ipaddr']??'',['dhcp','pppoe','pptp','l2tp'],true));
        if($external){
            $real=get_real_interface($name);
            if(!is_string($real) || !preg_match('/^[A-Za-z][A-Za-z0-9_.]{0,31}$/D',$real) || isset($wanMap[$real])){throw new RuntimeException();}
            $wan[]=$name;$wanMap[$real]=$name;
        }else{$internal[]=$name;}
        foreach([['get_interface_ip','get_interface_subnet'],['get_interface_ipv6','get_interface_subnetv6']] as [$getter,$maskGetter]){
            $address=$getter($name);$bits=$maskGetter($name);
            if(!is_string($address) || filter_var($address,FILTER_VALIDATE_IP)===false || str_starts_with($address,'fe80:')){continue;}
            $protected[]=$address;
            if(!$external && is_numeric($bits) && (int)$bits>0 && (int)$bits<=(str_contains($address,':')?128:32)){$lans[]=$address.'/'.(int)$bits;$dns[]=$address;}
        }
        foreach(['get_interface_gateway','get_interface_gateway_v6'] as $getter){
            if(function_exists($getter)){$address=$getter($name);if(is_string($address) && filter_var($address,FILTER_VALIDATE_IP)!==false){$protected[]=$address;}}
        }
    }
    foreach((array)config_get_path('system/dnsserver',[]) as $address){if(is_string($address) && filter_var($address,FILTER_VALIDATE_IP)!==false){$protected[]=$address;}}
    foreach((array)config_get_path('gateways/gateway_item',[]) as $gateway){if(is_array($gateway)){foreach(['gateway','monitor'] as $field){$address=$gateway[$field]??null;if(is_string($address) && filter_var($address,FILTER_VALIDATE_IP)!==false){$protected[]=$address;}}}}
    foreach((array)config_get_path('virtualip/vip',[]) as $vip){$address=is_array($vip)?($vip['subnet']??null):null;if(is_string($address) && filter_var($address,FILTER_VALIDATE_IP)!==false){$protected[]=$address;}}
    if(!$lans || !$internal || !$wan || count($wanMap)>16 || count($interfaces)>64){throw new RuntimeException();}
    $profile=($settings['profile']??'light')==='high'?'high':'light';
    $policy=['mode'=>'simulate','profile'=>['cpuClass'=>$profile,'ramGiB'=>8,'wanMbps'=>100,'localLlm'=>false,'remoteAiRequiredForBlocking'=>false],
        'lanCidrs'=>array_values(array_unique($lans)),'internalInterfaces'=>$internal,'wanInterfaces'=>$wan,'protectedIps'=>array_values(array_unique($protected)),
        'ttlSeconds'=>['suspected'=>900,'high'=>3600,'critical'=>14400],'maxEpisodeSeconds'=>14400,'maxEventAgeSeconds'=>120,'futureSkewSeconds'=>10,'maxEventBytes'=>8192,
        'maxActiveBlocks'=>128,'maxNewBlocksPerMinute'=>30,'maxRememberedEvents'=>4096,'maxAssetBindings'=>2048,
        'collectors'=>['pf-local'=>['external_probe']],'assetBindings'=>[],'recovery'=>['firewallDns'=>array_values(array_unique($dns)),'remediationHttps'=>[]]];
    echo json_encode(['schemaVersion'=>1,'mode'=>'defense','enabled'=>($settings['enabled']??'')==='yes','profile'=>$profile,'wanMap'=>$wanMap,'policy'=>$policy],JSON_THROW_ON_ERROR)."\n";
}catch(Throwable $e){fwrite(STDERR,"runtime_configuration_unavailable\n");exit(1);}
