<?php
/* Read/verify only. Dedicated isolated guest; no package install or execution. */
declare(strict_types=1);
const IDS_LAB_UUID='b4e470b7-351f-4f04-8d34-30264fe5ea89';
function ids_require(bool $ok,string $code):void{if(!$ok){throw new RuntimeException($code);}}
function ids_parents(string $path):void{
    $current='';foreach(explode('/',ltrim($path,'/')) as $part){$current.='/'.$part;$s=@lstat($current);ids_require(is_array($s)&&$s['uid']===0&&($s['mode']&0170000)===0040000&&($s['mode']&0022)===0,'unsafe_directory');}
}
function ids_run(array $args,string $directory,int $seconds=30):array{
    $p=proc_open($args,[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes,$directory,['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin','LC_ALL'=>'C']);
    ids_require(is_resource($p),'process_failed');foreach($pipes as $pipe){stream_set_blocking($pipe,false);} $out='';$err='';$until=microtime(true)+$seconds;$code=-1;
    try{do{$out.=stream_get_contents($pipes[1]);$err.=stream_get_contents($pipes[2]);ids_require(strlen($out)+strlen($err)<=65536,'process_output_limit');$s=proc_get_status($p);if(!$s['running']){$code=$s['exitcode'];break;}ids_require(microtime(true)<$until,'process_timeout');usleep(20000);}while(true);
        $out.=stream_get_contents($pipes[1]);$err.=stream_get_contents($pipes[2]);ids_require(strlen($out)+strlen($err)<=65536,'process_output_limit');
    }finally{if(proc_get_status($p)['running']){proc_terminate($p,9);}foreach($pipes as $pipe){fclose($pipe);}proc_close($p);}
    return [$code,$out,$err];
}
function ids_write(string $path,string $data):void{
    ids_parents(dirname($path));$h=fopen($path,'xb');ids_require(is_resource($h),'write_failed');try{ids_require(chmod($path,0600)&&fwrite($h,$data)===strlen($data)&&fflush($h)&&fsync($h),'write_failed');}finally{fclose($h);}
}
try{
    ids_require(PHP_SAPI==='cli'&&posix_getuid()===0&&posix_geteuid()===0&&$argc===3&&$argv[1]==='--verify-catalog'&&preg_match('/^[a-f0-9]{32}$/D',$argv[2])===1,'lab_cli_required');
    [$code,$uuid]=ids_run(['/sbin/sysctl','-n','kern.hostuuid'],'/');ids_require($code===0&&trim($uuid)===IDS_LAB_UUID,'wrong_guest');
    ids_require(trim(file_get_contents('/etc/version'))==='2.9.2-RELEASE'&&PHP_MAJOR_VERSION===8&&PHP_MINOR_VERSION===5,'wrong_base');
    ids_parents('/usr/local/share/pfSense/keys/pkg/trusted');ids_parents('/usr/local/share/pfSense/keys/pkg/revoked');
    $base='/root/artex-addon-lab';ids_parents($base);ids_require((lstat($base)['mode']&07777)===0700,'private_lab_required');
    $d=$base.'/ids-catalog-'.$argv[2];umask(0077);ids_require(mkdir($d,0700),'new_catalog_session_required');foreach(['repos','db','cache'] as $name){ids_require(mkdir($d.'/'.$name,0700),'private_directory_failed');}
    $repos=['artexIDSCore'=>'pfSense_v2_9_2_amd64-core','artexIDS'=>'pfSense_v2_9_2_amd64-pfSense_v2_9_2'];$conf='';
    foreach($repos as $name=>$source){$conf.=$name.': { url: "http://192.0.2.129:18088/'.$source.'", mirror_type: "NONE", signature_type: "FINGERPRINTS", fingerprints: "/usr/local/share/pfSense/keys/pkg", enabled: yes }'."\n";}
    ids_write($d.'/repos/ids.conf',$conf);
    $pkg=['/usr/local/sbin/pkg','-R',$d.'/repos','-o','PKG_DBDIR='.$d.'/db','-o','PKG_CACHEDIR='.$d.'/cache','-o','REPO_AUTOUPDATE=false','-o','PKG_ENV={}'];
    [$code,$out,$err]=ids_run([...$pkg,'update','-f'],$d);ids_write($d.'/catalog-verification.log',$out.$err);ids_require($code===0,'official_catalog_signature_verification_failed');
    [$code,$out,$err]=ids_run([...$pkg,'rquery','-U','-r','artexIDS','%n|%v|%q','pfSense-pkg-suricata','suricata'],$d);ids_require($code===0,'verified_package_query_failed');
    $rows=array_values(array_filter(explode("\n",trim($out))));sort($rows);ids_require(count($rows)===2,'unexpected_package_query');
    foreach($rows as $row){ids_require(preg_match('/^(?:pfSense-pkg-suricata|suricata)\|[0-9][0-9a-zA-Z._,+-]{0,50}\|FreeBSD:16:amd64$/D',$row)===1,'incompatible_package');}
    $receipt=['status'=>'official_catalog_signature_verified','base'=>'CE2.9.2','abi'=>'FreeBSD:16:amd64','nativeVerifier'=>'pkg with original Netgate fingerprints','cataloguesOriginal'=>true,'packages'=>$rows,'packageInstalled'=>false,'sensorStarted'=>false,'systemRepositoriesModified'=>false,'systemPackageDatabaseModified'=>false,'logSHA256'=>hash_file('sha256',$d.'/catalog-verification.log')];
    ids_write($d.'/receipt.json',json_encode($receipt,JSON_THROW_ON_ERROR|JSON_PRETTY_PRINT)."\n");echo json_encode($receipt,JSON_THROW_ON_ERROR),"\n";
}catch(Throwable $e){echo json_encode(['status'=>'failed','stage'=>$e->getMessage(),'packageInstalled'=>false,'sensorStarted'=>false],JSON_THROW_ON_ERROR),"\n";exit(1);}
