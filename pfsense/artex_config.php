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
    $internal=[];$wan=[];$wanMap=[];$interfaceMap=[];$lans=[];$protected=[];$dns=[];
    foreach($interfaces as $name=>$interface){
        if(!is_string($name) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,31}$/D',$name) || !is_array($interface)){throw new RuntimeException();}
        if(isset($interface['disabled'])){continue;}
        $real=get_real_interface($name);
        if(!is_string($real)||!preg_match('/^[A-Za-z][A-Za-z0-9_.]{0,31}$/D',$real)||isset($interfaceMap[$real])){throw new RuntimeException();}
        $interfaceMap[$real]=$name;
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
        'maxActiveBlocks'=>128,'maxNewBlocksPerMinute'=>$profile==='high'?60:30,'maxRememberedEvents'=>$profile==='high'?8192:4096,'maxAssetBindings'=>2048,
        'collectors'=>['pf-local'=>['external_probe']],'assetBindings'=>[],'recovery'=>['firewallDns'=>array_values(array_unique($dns)),'remediationHttps'=>[]]];
    $sensorProfiles=[];
    foreach((array)config_get_path('installedpackages/suricata/rule',[]) as $sensor){
        if(!is_array($sensor)||($sensor['enable']??'')!=='on'){continue;}
        $logical=$sensor['interface']??'';$real=array_search($logical,$interfaceMap,true);$uuid=$sensor['uuid']??'';
        if($real===false||!is_numeric($uuid)||(int)$uuid<1||(int)$uuid>65535){continue;}
        $passive=($sensor['blockoffenders']??'')!=='on'&&($sensor['blockoffenderskill']??'')!=='on'&&in_array($sensor['ips_mode']??'ips_mode_legacy',['ips_mode_legacy'],true);
        $metadata=($sensor['enable_eve_log']??'')==='on'&&in_array($sensor['eve_output_type']??'regular',['regular'],true)&&($sensor['eve_log_alerts']??'')==='on'&&($sensor['eve_log_flow']??'')==='on'&&($sensor['eve_log_stats']??'')==='on';
        foreach(['enable_file_store','enable_pcap_log','eve_log_alerts_payload','eve_log_alerts_packet','eve_log_alerts_metadata','eve_log_alerts_tagged','eve_log_http','eve_log_files','eve_log_tls','eve_log_dns','eve_log_smtp','eve_log_ssh','eve_log_anomaly','eve_log_drops'] as $field){if(!in_array($sensor[$field]??'',['','off'],true)){$metadata=false;}}
        foreach($sensor as $field=>$value){if(is_string($field)&&str_contains($field,'passthru')&&$value!==''){$metadata=false;}}
        foreach($sensor as $field=>$value){if(is_string($field)&&str_starts_with($field,'eve_log_')&&!in_array($field,['eve_log_alerts','eve_log_flow','eve_log_stats','eve_log_stats_totals','eve_log_stats_deltas','eve_log_stats_threads','eve_log_alerts_verdict'],true)&&!in_array($value,['','off'],true)){$metadata=false;}}
        $sensorProfiles[]=['uuid'=>(int)$uuid,'interface'=>$logical,'realInterface'=>$real,'passive'=>$passive,'metadataOnly'=>$metadata,'settingsSHA256'=>hash('sha256',json_encode($sensor,JSON_THROW_ON_ERROR))];
    }
    echo json_encode(['schemaVersion'=>1,'mode'=>'defense','enabled'=>($settings['enabled']??'')==='yes','profile'=>$profile,'wanMap'=>$wanMap,'interfaceMap'=>$interfaceMap,'sensorProfiles'=>$sensorProfiles,'policy'=>$policy],JSON_THROW_ON_ERROR)."\n";
}catch(Throwable $e){fwrite(STDERR,"runtime_configuration_unavailable\n");exit(1);}
