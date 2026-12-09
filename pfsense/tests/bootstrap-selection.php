<?php
/* Local bootstrap validation only. No network, install, secrets or PF changes. */
declare(strict_types=1);
if(PHP_SAPI!=='cli' || posix_geteuid()!==0 || $argc!==2){exit(77);}
set_exception_handler(static function(Throwable $error): void {
    fwrite(STDERR,json_encode(['bootstrapSelectionFailure'=>$error->getMessage()],JSON_THROW_ON_ERROR)."\n");
    exit(1);
});
if(file_exists('/usr/local/share/artex-update/installation.json')){throw new RuntimeException('fresh_lab_required');}
$source=file_get_contents($argv[1]);
$marker="\n/usr/local/bin/php -r '\n";
$start=strpos($source,$marker);
if($start===false){throw new RuntimeException('validator_not_found');}
$start+=strlen($marker);
$end=strpos($source,"\n' \"\$work/manifest.json\"",$start);
if($end===false){throw new RuntimeException('validator_end_not_found');}
$code="<?php\n".substr($source,$start,$end-$start);
$dir='/root/.artex-bootstrap-test-'.bin2hex(random_bytes(12));
if(!mkdir($dir,0700)){throw new RuntimeException('private_directory_failed');}
$paths=['validator.php','manifest.json','stdout','stderr'];
$checks=0;
try {
    file_put_contents($dir.'/validator.php',$code);
    $now=time();
    $base=['schemaVersion'=>1,'product'=>'artex-pfsense','productionReady'=>true,'version'=>'0.1.0','sequence'=>1,
        'sourceCommit'=>str_repeat('a',64),'createdAt'=>gmdate('Y-m-d\TH:i:s\Z',$now-60),'expiresAt'=>gmdate('Y-m-d\TH:i:s\Z',$now+3600),
        'targets'=>[['edition'=>'CE','version'=>'2.9.2','arch'=>'amd64','kernelAbi'=>1600018,'phpMajorMinor'=>'8.5']],
        'files'=>[['name'=>'artexd','bytes'=>9,'mode'=>0555,'sha256'=>hash('sha256','test-only')]]];
    foreach(['valid','matching_future_metadata','unapproved','expired','future','zero_sequence','bad_source','wrong_target','duplicate_binary','invalid_date','wrong_requested_version'] as $case){
        $m=$base;$version='latest';$release='2.9.2';
        switch($case){
            case 'matching_future_metadata':$release='2.99.0';$m['targets'][0]['version']=$release;break;
            case 'unapproved':$m['productionReady']=false;break;
            case 'expired':$m['expiresAt']=gmdate('Y-m-d\TH:i:s\Z',$now-1);break;
            case 'future':$m['createdAt']=gmdate('Y-m-d\TH:i:s\Z',$now+600);break;
            case 'zero_sequence':$m['sequence']=0;break;
            case 'bad_source':$m['sourceCommit']='invalid';break;
            case 'wrong_target':$m['targets'][0]['kernelAbi']=1;break;
            case 'duplicate_binary':$m['files'][]=$m['files'][0];break;
            case 'invalid_date':$m['createdAt']='2026-13-09T00:00:00Z';break;
            case 'wrong_requested_version':$version='0.2.0';break;
        }
        file_put_contents($dir.'/manifest.json',json_encode($m,JSON_THROW_ON_ERROR));
        $process=proc_open(['/usr/local/bin/php','-d','memory_limit=512M',$dir.'/validator.php',$dir.'/manifest.json',$release,'1600018','8.5','install',$version],
            [0=>['file','/dev/null','r'],1=>['file',$dir.'/stdout','w'],2=>['file',$dir.'/stderr','w']],$pipes,'/',
            ['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin','LC_ALL'=>'C'],['bypass_shell'=>true]);
        if(!is_resource($process)){throw new RuntimeException('validator_start_failed');}
        $deadline=microtime(true)+5.0;
        do {$status=proc_get_status($process);if(!$status['running']){break;}if(microtime(true)>$deadline){proc_terminate($process,9);proc_close($process);throw new RuntimeException('validator_timeout');}usleep(1000);} while(true);
        proc_close($process);
        $accepted=in_array($case,['valid','matching_future_metadata'],true);
        if(($status['exitcode']===0)!==$accepted){throw new RuntimeException('validator_case_failed:'.$case);}
        if($accepted && file_get_contents($dir.'/stdout')!=="0.1.0\n".hash('sha256','test-only')."\n9\n"){throw new RuntimeException('selection_differs');}
        $checks++;
    }
    echo json_encode(['bootstrapSelectionChecks'=>$checks,'networkCalls'=>false,'installationApplied'=>false],JSON_THROW_ON_ERROR)."\n";
} finally {
    foreach($paths as $name){if(is_file($dir.'/'.$name)){unlink($dir.'/'.$name);}}
    rmdir($dir);
}
