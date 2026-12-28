<?php
/* Native package hook and root-only activation; no public PHP endpoint.
 * A separate file makes historical recovery safe: pkg_call_plugins skips a
 * missing include after restoring a release that predates this integration. */
declare(strict_types=1);
const ARTEX_NGINX_INCLUDE = '/usr/local/pkg/artex_nginx.inc';

function artex_nginx_plugin_nginx(array $params): string {
    if (($params['section'] ?? '') !== 'location') { return ''; }
    return <<<'NGINX'

        # ARTEX own API: retain JSON error bodies, including 404 and 503.
        location = /artex_noc_api.php {
            try_files $uri =404;
            fastcgi_pass unix:/var/run/php-fpm.socket;
            fastcgi_index index.php;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param HTTP_PROXY "";
            fastcgi_read_timeout 180;
            fastcgi_intercept_errors off;
            include /usr/local/etc/nginx/fastcgi_params;
        }

NGINX;
}

function artex_nginx_record(): array {
    return ['name'=>'artex-nginx-hook','configurationfile'=>'artex_nginx.xml',
        'include_file'=>ARTEX_NGINX_INCLUDE,'plugins'=>['item'=>[['type'=>'plugin_nginx']]]];
}
function artex_nginx_packages(array $packages, bool $enable): array {
    $expected=artex_nginx_record();$result=[];$found=false;
    foreach($packages as $entry){
        if(!is_array($entry)){throw new RuntimeException('native_package_config_invalid');}
        $ours=($entry['name']??'')===$expected['name']||($entry['configurationfile']??'')===$expected['configurationfile']||($entry['include_file']??'')===ARTEX_NGINX_INCLUDE;
        if(!$ours){$result[]=$entry;continue;}
        // Array key order may change on native XML serialization; values and
        // the complete owned namespace must still be exact.
        $keys=array_keys($entry);sort($keys);$expectedKeys=array_keys($expected);sort($expectedKeys);
        if($found||$keys!==$expectedKeys||$entry['name']!==$expected['name']||$entry['configurationfile']!==$expected['configurationfile']||$entry['include_file']!==$expected['include_file']||$entry['plugins']!==$expected['plugins']){throw new RuntimeException('webgui_namespace_conflict');}
        $found=true;if($enable){$result[]=$entry;}
    }
    if($enable&&!$found){$result[]=$expected;}
    return $result;
}

function artex_nginx_menus(array $menus, bool $enable): array {
    $expected = ['name'=>'pfSenseNewGen NOC','section'=>'Services','url'=>'/artex_noc.php',
        'tooltiptext'=>'Monitoramento e resposta a ameaças'];
    $legacy=$expected;$legacy['name']='ARTEX NOC';
    $result=[];$found=false;
    foreach($menus as $menu){
        if(!is_array($menu)){throw new RuntimeException('native_menu_config_invalid');}
        if(($menu['name']??'')===$expected['name']||($menu['url']??'')===$expected['url']){
            if(($menu!==$expected&&$menu!==$legacy)||$found){throw new RuntimeException('native_menu_collision');}
            $found=true;if($enable){$result[]=$expected;}
        }else{$result[]=$menu;}
    }
    if($enable&&!$found){$result[]=$expected;}
    return $result;
}

function artex_nginx_configure(bool $enable): array {
    if(PHP_SAPI!=='cli'||posix_getuid()!==0||posix_geteuid()!==0||__FILE__!==ARTEX_NGINX_INCLUDE){throw new RuntimeException('root_installed_cli_required');}
    if(trim(file_get_contents('/etc/version'))!=='2.9.2-RELEASE'||PHP_MAJOR_VERSION!==8||PHP_MINOR_VERSION!==5||php_uname('m')!=='amd64'){throw new RuntimeException('unsupported_native_webgui');}
    $st=lstat(ARTEX_NGINX_INCLUDE);
    if($st===false||$st['uid']!==0||($st['mode']&0170000)!==0100000||($st['mode']&0022)!==0||$st['nlink']!==1){throw new RuntimeException('untrusted_webgui_hook');}
    require_once('/etc/inc/config.inc');require_once('/etc/inc/functions.inc');require_once('/etc/inc/pfsense-utils.inc');require_once('/etc/inc/system.inc');
    if(!function_exists('pkg_call_plugins')||!function_exists('system_webgui_start')||!is_file('/usr/local/etc/nginx/fastcgi_params')){throw new RuntimeException('unsupported_native_webgui_hook');}
    $lock=lock('config',LOCK_EX);if(!isset($lock)){throw new RuntimeException('native_config_lock_failed');}
    try{
        $path=g_get('cf_conf_path').'/config.xml';$config=parse_xml_config($path,[g_get('xml_rootobj')]);
        if(!is_array($config)){throw new RuntimeException('native_config_invalid');}
        if(!isset($config['installedpackages'])||$config['installedpackages']===''){$config['installedpackages']=[];}
        if(!is_array($config['installedpackages'])){throw new RuntimeException('native_package_config_invalid');}
        $before=$config['installedpackages']['package']??[];if($before===''){$before=[];}
        if(!is_array($before)){throw new RuntimeException('native_package_config_invalid');}
        $menuBefore=$config['installedpackages']['menu']??[];if($menuBefore===''){$menuBefore=[];}
        if(!is_array($menuBefore)){throw new RuntimeException('native_menu_config_invalid');}
        $after=artex_nginx_packages($before,$enable);$menuAfter=artex_nginx_menus($menuBefore,$enable);
        $changed=$before!==$after||$menuBefore!==$menuAfter;
        if($changed){
            $config['installedpackages']['package']=$after;
            $config['installedpackages']['menu']=$menuAfter;
            $config['revision']=['time'=>time(),'description'=>$enable?'ARTEX own API nginx hook registered':'ARTEX own API nginx hook removed','username'=>'ARTEX root installer'];
            if(!safe_write_file($path,dump_xml_config($config,g_get('xml_rootobj')))){throw new RuntimeException('native_config_write_failed');}
            unlink_if_exists(g_get('tmp_path').'/config.cache');
        }
    }finally{unlock($lock);}
    config_read_file(false,false);
    // Native API regenerates/restarts only webConfigurator. No generated
    // nginx file, global error_page, firewall rule or repository is edited.
    if(system_webgui_start()!==0){throw new RuntimeException('native_webgui_reload_failed');}
    return ['ok'=>true,'hookRegistered'=>$enable,'menuRegistered'=>$enable,'configurationChanged'=>$changed,'nativeWebguiReloadCommandSucceeded'=>true,
        'location'=>'/artex_noc_api.php','globalErrorHandlingChanged'=>false,'authenticationBypassed'=>false,'httpReadbackStillRequired'=>true];
}

if(PHP_SAPI==='cli'&&realpath($_SERVER['SCRIPT_FILENAME']??'')===__FILE__){
    ini_set('display_errors','0');
    try{
        if($argc!==2||!in_array($argv[1],['--configure-webgui','--remove-webgui'],true)){throw new RuntimeException('exact_webgui_operation_required');}
        echo json_encode(artex_nginx_configure($argv[1]==='--configure-webgui'),JSON_THROW_ON_ERROR),"\n";
    }catch(Throwable $e){$code=$e instanceof RuntimeException&&preg_match('/^[a-z_]{1,64}$/D',$e->getMessage())?$e->getMessage():'native_webgui_configuration_failed';echo json_encode(['ok'=>false,'error'=>$code,'httpReadbackStillRequired'=>true],JSON_THROW_ON_ERROR),"\n";exit(1);}
}
