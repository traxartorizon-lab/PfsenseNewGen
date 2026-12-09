<?php
/* Privileged native adapter. CLI/root only, fixed operations and alias names.
 * Models and web requests cannot supply commands, paths, rules or addresses.
 * Desired addresses come exclusively from the root-owned NOC journal. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || $argc !== 1) { exit(77); }
ini_set('display_errors', '0');
require_once('/etc/inc/config.inc');
require_once('/etc/inc/functions.inc');
require_once('/etc/inc/interfaces.inc');
const ARTEX_PF_MARKER = 'ARTEX managed v1';
const ARTEX_PF_SENTINEL = '127.0.0.2';
const ARTEX_PF_SENTINELS = ['100::dead:beef','127.0.0.2'];
const ARTEX_PF_STATE = '/usr/local/share/pfsense-ligth-lab/noc-defense-state.json';
const ARTEX_PF_ALIASES = ['block_source' => 'AI_SUSPECT_SOURCES', 'block_destination' => 'AI_SUSPECT_DESTS', 'quarantine_host' => 'AI_QUARANTINE'];

function artex_pf_command(array $args, ?string $input = null): string {
    $pipes = [];
    $process = proc_open(array_merge(['/sbin/pfctl'], $args), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, '/', ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL' => 'C'], ['bypass_shell' => true]);
    if (!is_resource($process)) { throw new RuntimeException('pf_start_failed'); }
    $out = ''; $err = ''; $deadline = microtime(true) + 3.0;
    try {
        if ($input !== null && fwrite($pipes[0], $input) !== strlen($input)) { throw new RuntimeException('pf_input_failed'); }
        fclose($pipes[0]); unset($pipes[0]);
        stream_set_blocking($pipes[1], false); stream_set_blocking($pipes[2], false);
        do {
            $out .= stream_get_contents($pipes[1]); $err .= stream_get_contents($pipes[2]);
            if (strlen($out) + strlen($err) > 131072 || microtime(true) > $deadline) { throw new RuntimeException('pf_budget_exceeded'); }
            $status = proc_get_status($process);
            if (!$status['running']) { break; }
            usleep(1000);
        } while (true);
        $out .= stream_get_contents($pipes[1]); $err .= stream_get_contents($pipes[2]);
        if ($status['exitcode'] !== 0) { throw new RuntimeException('pf_command_failed'); }
        return $out;
    } finally {
        foreach ($pipes as $pipe) { if (is_resource($pipe)) { fclose($pipe); } }
        $status = proc_get_status($process);
        if ($status['running']) { proc_terminate($process, 9); }
        proc_close($process);
    }
}
function artex_pf_address(string $value): string {
    if (filter_var($value, FILTER_VALIDATE_IP) === false || str_contains($value, '%')) { throw new RuntimeException('invalid_numeric_address'); }
    $binary = inet_pton($value);
    if ($binary === false || strlen($binary) === 16 && substr($binary, 0, 12) === str_repeat("\0", 10) . "\xff\xff") { throw new RuntimeException('mapped_address_refused'); }
    return inet_ntop($binary);
}
function artex_pf_in_prefix(string $ip, string $network, int $bits): bool {
    $a = inet_pton($ip); $b = inet_pton($network);
    if ($a === false || $b === false || strlen($a) !== strlen($b) || $bits < 0 || $bits > strlen($a)*8) { return false; }
    for ($i = 0; $i < strlen($a); $i++) {
        $mask = $bits >= 8 ? 255 : ($bits > 0 ? (255 << (8-$bits)) & 255 : 0);
        if ((ord($a[$i]) & $mask) !== (ord($b[$i]) & $mask)) { return false; }
        $bits -= min(8, max(0, $bits));
    }
    return true;
}
function artex_pf_runtime_interfaces(array $config): array {
    static $result = null;
    if ($result !== null) { return $result; }
    $result = [];
    foreach (($config['interfaces'] ?? []) as $name => $interface) {
        $values = [];
        foreach (['get_interface_ip','get_interface_ipv6','get_interface_gateway','get_interface_gateway_v6','get_interface_subnet','get_interface_subnetv6'] as $getter) {
            $values[$getter] = function_exists($getter) ? $getter($name) : null;
        }
        $result[$name] = $values;
    }
    return $result;
}
function artex_pf_scope(string $ip, string $action, array $config): void {
    foreach ([['0.0.0.0',8],['127.0.0.0',8],['169.254.0.0',16],['224.0.0.0',4],['240.0.0.0',4],['::',128],['::1',128],['100::',64],['fe80::',10],['ff00::',8]] as [$network,$bits]) {
        if (artex_pf_in_prefix($ip,$network,$bits)) { throw new RuntimeException('protected_address_class'); }
    }
    $lan = false;
    $runtime = artex_pf_runtime_interfaces($config);
    foreach (($config['interfaces'] ?? []) as $name => $interface) {
        $gateway = $interface['gateway'] ?? '';
        $internal = $name === 'lan' || ($name !== 'wan' && ($gateway === '' || $gateway === 'none') && !in_array($interface['ipaddr'] ?? '', ['dhcp','pppoe','pptp','l2tp'], true));
        foreach ([['ipaddr','subnet'],['ipaddrv6','subnetv6']] as [$field,$mask]) {
            $address = $interface[$field] ?? '';
            if (!is_string($address) || filter_var($address, FILTER_VALIDATE_IP) === false) { continue; }
            if (inet_pton($ip) === inet_pton($address)) { throw new RuntimeException('firewall_address_protected'); }
            if ($internal && isset($interface[$mask]) && artex_pf_in_prefix($ip, $address, (int)$interface[$mask])) { $lan = true; }
        }
        // Include dynamic addresses, which need not appear literally in XML.
        foreach (['get_interface_ip','get_interface_ipv6','get_interface_gateway','get_interface_gateway_v6'] as $getter) {
                $address = $runtime[$name][$getter] ?? null;
                if (is_string($address) && @inet_pton(explode('%', $address, 2)[0]) === inet_pton($ip)) { throw new RuntimeException('dynamic_firewall_or_gateway_protected'); }
        }
        if ($internal) {
            foreach ([['get_interface_ip','get_interface_subnet'],['get_interface_ipv6','get_interface_subnetv6']] as [$getter,$maskGetter]) {
                $address = $runtime[$name][$getter] ?? null; $bits = $runtime[$name][$maskGetter] ?? null;
                if (is_string($address) && filter_var($address, FILTER_VALIDATE_IP) !== false && is_numeric($bits) && artex_pf_in_prefix($ip,$address,(int)$bits)) { $lan = true; }
            }
        }
    }
    foreach ((array)($config['gateways']['gateway_item'] ?? []) as $gateway) {
        if (!is_array($gateway)) { continue; }
        foreach (['gateway','monitor'] as $field) {
            if (is_string($gateway[$field] ?? null) && @inet_pton($gateway[$field]) === inet_pton($ip)) { throw new RuntimeException('configured_gateway_protected'); }
        }
    }
    foreach ((array)($config['virtualip']['vip'] ?? []) as $vip) {
        if (is_array($vip) && is_string($vip['subnet'] ?? null) && @inet_pton($vip['subnet']) === inet_pton($ip)) { throw new RuntimeException('virtual_firewall_address_protected'); }
    }
    foreach (($config['system']['dnsserver'] ?? []) as $dns) {
        if (is_string($dns) && @inet_pton($dns) === inet_pton($ip)) { throw new RuntimeException('dns_server_protected'); }
    }
    if (($action === 'quarantine_host') !== $lan) { throw new RuntimeException('address_role_changed'); }
}
function artex_pf_wanted(array $config, bool $removeOnly = false): array {
    $GLOBALS['artex_pf_invalidation'] = [];
    $wanted = array_fill_keys(array_values(ARTEX_PF_ALIASES), ARTEX_PF_SENTINELS);
    if (!file_exists(ARTEX_PF_STATE)) { return $wanted; }
    $s = lstat(ARTEX_PF_STATE);
    if ($s === false || $s['uid'] !== 0 || ($s['mode'] & 0170000) !== 0100000 || ($s['mode'] & 07777) !== 0600 || $s['nlink'] !== 1 || $s['size'] > 1048576) { throw new RuntimeException('unsafe_state_file'); }
    $state = json_decode(file_get_contents(ARTEX_PF_STATE), true, 32, JSON_THROW_ON_ERROR);
    if (($state['version'] ?? null) !== 1 || !is_array($state['blocks'] ?? null) || count($state['blocks']) > 128) { throw new RuntimeException('invalid_state'); }
    foreach ($state['blocks'] as $block) {
        $action = $block['action'] ?? '';
        if (!isset(ARTEX_PF_ALIASES[$action]) || ($block['alias'] ?? '') !== ARTEX_PF_ALIASES[$action] || !is_bool($block['desired'] ?? null)) { throw new RuntimeException('invalid_state_scope'); }
        if (!$block['desired']) { continue; }
        $expires = preg_replace('/(\.\d{6})\d+(?=Z|[+-])/', '$1', $block['expiresAt'] ?? '');
        if (!is_string($expires) || strlen($expires) > 35 || (float)(new DateTimeImmutable($expires))->format('U.u') <= microtime(true)) { continue; }
        $ip = artex_pf_address($block['ip']);
        try { artex_pf_scope($ip, $action, $config); }
        catch (RuntimeException $error) { if ($removeOnly) { continue; } throw $error; }
        $wanted[ARTEX_PF_ALIASES[$action]][] = $ip;
        if (($block['confirmed'] ?? false) !== true) { $GLOBALS['artex_pf_invalidation'][$ip] = true; }
    }
    foreach ($wanted as &$addresses) { $addresses = array_values(array_unique($addresses)); sort($addresses, SORT_STRING); }
    unset($addresses);
    return $wanted;
}
function artex_pf_rules(): array {
    $definitions = [['source','in','AI_SUSPECT_SOURCES',null],['destination','in',null,'AI_SUSPECT_DESTS'],['quarantine-source','in','AI_QUARANTINE',null],['quarantine-destination','out',null,'AI_QUARANTINE']];
    $rules = [];
    foreach ($definitions as $i => [$name,$direction,$from,$to]) {
        // Quiet established mitigations avoid a per-packet log storm on small
        // appliances. Detection/expiry/operator actions retain their own audit.
        $rules[] = ['type'=>'block','interface'=>'any','ipprotocol'=>'inet46','direction'=>$direction,'floating'=>'yes','quick'=>'yes',
            'source'=>$from === null ? ['any'=>''] : ['address'=>$from], 'destination'=>$to === null ? ['any'=>''] : ['address'=>$to],
            'descr'=>ARTEX_PF_MARKER . ' ' . $name, 'tracker'=>(string)(1900010101+$i)];
    }
    return $rules;
}
function artex_pf_alias_indexes(array $config): array {
    $indexes = [];
    foreach (($config['aliases']['alias'] ?? []) as $index => $alias) {
        if (in_array($alias['name'] ?? '', array_values(ARTEX_PF_ALIASES), true)) {
            if (isset($indexes[$alias['name']]) || ($alias['type'] ?? '') !== 'network' || ($alias['descr'] ?? '') !== ARTEX_PF_MARKER) { throw new RuntimeException('alias_namespace_conflict'); }
            $indexes[$alias['name']] = $index;
        }
    }
    return $indexes;
}
function artex_pf_kernel_rules(): void {
    $rules = artex_pf_command(['-sr']);
    foreach (artex_pf_rules() as $expected) {
        $found = [];
        foreach (explode("\n",$rules) as $line) {
            if (!str_contains($line,$expected['descr'].'"')) { continue; }
            $from = isset($expected['source']['address']) ? '<'.$expected['source']['address'].'>' : 'any';
            $to = isset($expected['destination']['address']) ? '<'.$expected['destination']['address'].'>' : 'any';
            $pattern='~^block drop '.$expected['direction'].'(?: log)? quick (inet6?) from '.preg_quote($from,'~').' to '.preg_quote($to,'~').' label "id='.$expected['tracker'].'" label "tags=user_rule" label "descr='.preg_quote($expected['descr'],'~').'" ridentifier '.$expected['tracker'].'$~D';
            if (!preg_match($pattern,$line,$matches)) { throw new RuntimeException('managed_kernel_scope_changed'); }
            $found[$matches[1]==='inet6'?6:4]=true;
        }
        if (!isset($found[4],$found[6])) { throw new RuntimeException('managed_kernel_rule_missing'); }
    }
}
function artex_pf_table_contents(string $alias): array {
    if (!in_array($alias,array_values(ARTEX_PF_ALIASES),true)) { throw new RuntimeException('table_namespace_refused'); }
    $actual=[];
    foreach (preg_split('/\s+/',trim(artex_pf_command(['-t',$alias,'-T','show']))) as $address) {
        if ($address!=='') { $actual[]=artex_pf_address($address); }
        if (count($actual)>130) { throw new RuntimeException('managed_table_capacity'); }
    }
    $actual=array_values(array_unique($actual)); sort($actual,SORT_STRING);
    return $actual;
}
function artex_pf_tables(array $wanted, bool $replace): void {
    artex_pf_kernel_rules();
    foreach ($wanted as $alias => $addresses) {
        if ($replace) { artex_pf_command(['-t',$alias,'-T','replace','-f','-'], implode("\n",$addresses)."\n"); }
        $actual=artex_pf_table_contents($alias);
        if ($actual !== $addresses) { throw new RuntimeException('kernel_table_mismatch'); }
    }
    if ($replace) {
        foreach (array_keys($GLOBALS['artex_pf_invalidation'] ?? []) as $ip) {
            // Selective state invalidation in both directions, including NAT
            // states. Never flush unrelated connections or global rules.
            artex_pf_command(['-k',$ip]);
            artex_pf_command(['-k',str_contains($ip,':') ? '::/0' : '0.0.0.0/0','-k',$ip]);
        }
    }
}

try {
    $input = file_get_contents('php://stdin', false, null, 0, 4097);
    if ($input === false || strlen($input) > 4096) { throw new RuntimeException('request_limit'); }
    $request = json_decode($input,true,8,JSON_THROW_ON_ERROR);
    if (!is_array($request) || array_keys($request) !== ['operation'] || !in_array($request['operation'], ['install','sync','verify','expire'], true)) { throw new RuntimeException('operation_refused'); }
    $operation = $request['operation'];
    $lock = lock('config', $operation === 'verify' ? LOCK_SH : LOCK_EX);
    if (!isset($lock)) { throw new RuntimeException('native_config_lock_failed'); }
    try {
        $path = g_get('cf_conf_path') . '/config.xml';
        $config = parse_xml_config($path,[g_get('xml_rootobj')]);
        if (!is_array($config) || empty($config['interfaces']['lan'])) { throw new RuntimeException('native_config_invalid'); }
        // Native XML represents an empty <aliases/> element as an empty
        // string, rather than an array. Normalize only that empty case.
        foreach (['aliases','filter'] as $container) {
            if (!isset($config[$container]) || $config[$container] === '') { $config[$container] = []; }
            if (!is_array($config[$container])) { throw new RuntimeException('native_config_invalid'); }
        }
        foreach ([['aliases','alias'],['filter','rule']] as [$container,$items]) {
            if (!isset($config[$container][$items]) || $config[$container][$items] === '') { $config[$container][$items] = []; }
            if (!is_array($config[$container][$items])) { throw new RuntimeException('native_config_invalid'); }
        }
        $indexes = artex_pf_alias_indexes($config);
        $wanted = artex_pf_wanted($config,$operation==='expire');
        if ($operation === 'install') {
            $backup='/usr/local/share/pfsense-ligth-lab/native-filter-original.xml';
            if (!file_exists($backup) && !is_link($backup)) {
                $h=fopen($backup,'xb');
                $original=file_get_contents($path);
                if ($h===false || $original===false || !chmod($backup,0600) || fwrite($h,$original)!==strlen($original) || !fflush($h) || !fsync($h)) { throw new RuntimeException('native_backup_failed'); }
                fclose($h);
            } else {
                $st=lstat($backup);
                if ($st===false || $st['uid']!==0 || ($st['mode'] & 0170000)!==0100000 || ($st['mode'] & 07777)!==0600 || $st['nlink']!==1) { throw new RuntimeException('unsafe_native_backup'); }
            }
            $trackers = array_column(artex_pf_rules(),'tracker');
            $others = [];
            foreach (($config['filter']['rule'] ?? []) as $rule) {
                if (in_array((string)($rule['tracker'] ?? ''),$trackers,true)) {
                    if (!str_starts_with($rule['descr'] ?? '', ARTEX_PF_MARKER . ' ')) { throw new RuntimeException('rule_namespace_conflict'); }
                } else { $others[]=$rule; }
            }
            $config['filter']['rule']=array_merge(artex_pf_rules(),$others);
            foreach (array_values(ARTEX_PF_ALIASES) as $alias) {
                if (!isset($indexes[$alias])) {
                    $config['aliases']['alias'][]=['name'=>$alias,'type'=>'network','address'=>implode(' ',ARTEX_PF_SENTINELS),'descr'=>ARTEX_PF_MARKER];
                }
            }
            $indexes=artex_pf_alias_indexes($config);
        } elseif (count($indexes) !== 3) { throw new RuntimeException('managed_alias_missing'); }
        if ($operation !== 'install') {
            foreach (artex_pf_rules() as $i=>$expected) {
                $actual=$config['filter']['rule'][$i] ?? null;
                if (!is_array($actual)) { throw new RuntimeException('managed_rule_order_changed'); }
                foreach ($expected as $key=>$value) {
                    if (($actual[$key] ?? null) !== $value) { throw new RuntimeException('managed_rule_config_changed'); }
                }
            }
        }
        if ($operation==='expire') {
            // Recovery only removes effects. A desired add that was never
            // confirmed in the kernel cannot be installed by this operation.
            // Only reserved, non-routable sentinels may be restored.
            artex_pf_kernel_rules();
            foreach ($wanted as $alias=>$addresses) {
                $wanted[$alias]=array_values(array_unique(array_merge(ARTEX_PF_SENTINELS,array_intersect($addresses,artex_pf_table_contents($alias)))));
                sort($wanted[$alias],SORT_STRING);
            }
            unset($GLOBALS['artex_pf_invalidation']);
        }
        $changed=$operation==='install';
        foreach ($wanted as $alias=>$addresses) {
            $text=implode(' ',$addresses);
            if (($config['aliases']['alias'][$indexes[$alias]]['address'] ?? '') !== $text) {
                $config['aliases']['alias'][$indexes[$alias]]['address']=$text; $changed=true;
            }
        }
        if ($operation==='verify' && $changed) { throw new RuntimeException('persistent_alias_mismatch'); }
        if ($changed && $operation!=='verify') {
            // Same native atomic write/cache invalidation as config_write_file,
            // with read+modify+write covered by one config lock.
            $config['revision']=['time'=>time(),'description'=>'ARTEX containment transaction','username'=>'ARTEX local service'];
            if (!safe_write_file($path,dump_xml_config($config,g_get('xml_rootobj')))) { throw new RuntimeException('native_config_write_failed'); }
            unlink_if_exists(g_get('tmp_path').'/config.cache');
        }
    } finally { unlock($lock); }
    if ($operation==='install') {
        config_read_file(false,false);
        require_once('/etc/inc/functions.inc');
        require_once('/etc/inc/filter.inc');
        require_once('/etc/inc/shaper.inc');
        // filter_configure only queues an asynchronous reload. Wait for the
        // native synchronous path before claiming kernel verification. Do not
        // ask the reload to delete unrelated existing connection states.
        filter_configure_sync(false);
    }
    artex_pf_tables($wanted,$operation!=='verify');
    echo json_encode(['ok'=>true,'kernelVerified'=>true,'aliases'=>3,'mode'=>'defense'],JSON_THROW_ON_ERROR)."\n";
} catch (Throwable $e) {
    $stage=$e instanceof RuntimeException ? $e->getMessage() : 'native_adapter_error';
    if (!preg_match('/^[a-z_]{1,64}$/',$stage)) { $stage='native_adapter_error'; }
    echo json_encode(['ok'=>false,'error'=>$stage,'class'=>get_class($e),'line'=>$e->getLine()],JSON_THROW_ON_ERROR)."\n";
    exit(1);
}
