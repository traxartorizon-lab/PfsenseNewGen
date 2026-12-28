<?php
/* Pure scope/configuration checks; does not simulate native activation. */
declare(strict_types=1);
require_once($argv[1]??__DIR__.'/../artex_nginx.inc');
$checks=0;
function nginx_check(bool $ok):void{global $checks;if(!$ok){throw new RuntimeException('nginx_hook_contract_failed');}$checks++;}
$foreign=[['name'=>'other','configurationfile'=>'other.xml','include_file'=>'/usr/local/pkg/other.inc']];
$enabled=artex_nginx_packages($foreign,true);
$menuForeign=[['name'=>'Other','section'=>'Status','url'=>'/other.php']];
$menus=artex_nginx_menus($menuForeign,true);
nginx_check($menus[0]===$menuForeign[0]&&count($menus)===2&&$menus[1]['section']==='Services'&&$menus[1]['url']==='/artex_noc.php');
nginx_check(artex_nginx_menus($menus,true)===$menus);
nginx_check(artex_nginx_menus($menus,false)===$menuForeign);
$legacyMenu=$menus;$legacyMenu[1]['name']='ARTEX NOC';
nginx_check(artex_nginx_menus($legacyMenu,true)===$menus);
$legacyBad=$legacyMenu;$legacyBad[1]['section']='Status';$rejected=false;
try{artex_nginx_menus($legacyBad,true);}catch(RuntimeException $e){$rejected=true;}nginx_check($rejected);
$badMenu=$menus;$badMenu[1]['url']='/foreign.php';$rejected=false;
try{artex_nginx_menus($badMenu,true);}catch(RuntimeException $e){$rejected=true;}nginx_check($rejected);
$rejected=false;try{artex_nginx_menus([$menus[1],$menus[1]],true);}catch(RuntimeException $e){$rejected=true;}nginx_check($rejected);
nginx_check($enabled[0]===$foreign[0]&&count($enabled)===2);
nginx_check(artex_nginx_packages($enabled,true)===$enabled);
nginx_check(artex_nginx_packages($enabled,false)===$foreign);
foreach(['name','configurationfile','include_file'] as $key){$bad=$foreign;$bad[0][$key]=artex_nginx_record()[$key];$rejected=false;try{artex_nginx_packages($bad,true);}catch(RuntimeException $e){$rejected=true;}nginx_check($rejected);}
$rejected=false;try{artex_nginx_packages([artex_nginx_record(),artex_nginx_record()],true);}catch(RuntimeException $e){$rejected=true;}nginx_check($rejected);
$location=artex_nginx_plugin_nginx(['section'=>'location']);
nginx_check(substr_count($location,'location = /artex_noc_api.php')===1&&!str_contains($location,'location /'));
nginx_check(str_contains($location,'fastcgi_intercept_errors off;')&&!str_contains($location,'error_page'));
nginx_check(str_contains($location,'HTTP_PROXY ""')&&str_contains($location,'/var/run/php-fpm.socket'));
nginx_check(artex_nginx_plugin_nginx(['section'=>'server'])==='');
$nativeXML=false;
if(PHP_OS_FAMILY==='BSD'&&is_file('/etc/inc/config.inc')){
    require_once('/etc/inc/config.inc');
    foreach([[$enabled[1]],$enabled] as $fixture){
        $tmp=__DIR__.'/.nginx-hook-xml-'.bin2hex(random_bytes(8));
        try{$xml=dump_xml_config(['installedpackages'=>['package'=>$fixture]],g_get('xml_rootobj'));$h=fopen($tmp,'xb');if($h===false){throw new RuntimeException('native_xml_temp_failed');}chmod($tmp,0600);fwrite($h,$xml);fclose($h);$parsed=parse_xml_config($tmp,[g_get('xml_rootobj')]);$rows=$parsed['installedpackages']['package']??null;nginx_check(is_array($rows)&&artex_nginx_packages($rows,true)===$rows);}finally{if(is_file($tmp)){unlink($tmp);}}
    }
    $nativeXML=true;
}
echo json_encode(['ok'=>true,'checks'=>$checks,'nativeXMLRoundTrip'=>$nativeXML,'nativeActivationTested'=>false],JSON_THROW_ON_ERROR),"\n";
