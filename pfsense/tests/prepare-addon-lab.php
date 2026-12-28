<?php
/* Operator CLI only, exclusively administered host-only VM. Official reboot applies
 * changes. Native write_config locks internally: transform/write is not atomic. */
declare(strict_types=1);
const ARTEX_LAB_PRIVATE = '/root/artex-addon-lab';
const ARTEX_LAB_MARKER = 'ARTEX isolated addon lab v1';
const ARTEX_LAB_TRACKER = '1765621300';
const ARTEX_LAB_ARCHIVE_UUID = 'b4e470b7-351f-4f04-8d34-30264fe5ea89';
const ARTEX_LAB_PF_ALIASES = ['AI_SUSPECT_SOURCES','AI_SUSPECT_DESTS','AI_QUARANTINE'];
function labRequire(bool $ok, string $code): void { if (!$ok) { $GLOBALS['artexAddonLabReason'] = $code; throw new RuntimeException($code); } }
function labValidateStat(array|false $s, int $mode): array {
    labRequire(is_array($s) && $s['uid'] === 0 && ($s['mode'] & 0170000) === 0100000 && ($s['mode'] & 07777) === $mode && $s['nlink'] === 1, 'unsafe_file');
    return $s;
}
function labStat(string $path, int $mode): array {
    clearstatcache(true, $path); return labValidateStat(@lstat($path), $mode);
}
function labConfigMode(array|false $s): int {
    labRequire(is_array($s) && in_array($s['mode'] & 07777, [0600,0640,0644], true), 'unsafe_config_mode');
    $mode = $s['mode'] & 07777; labValidateStat($s, $mode); return $mode;
}
function labParents(string $path): void {
    $current = '';
    foreach (explode('/', ltrim($path, '/')) as $part) {
        labRequire($part !== '' && $part !== '.' && $part !== '..', 'unsafe_directory'); $current .= '/' . $part;
        $s = @lstat($current);
        labRequire(is_array($s) && $s['uid'] === 0 && ($s['mode'] & 0170000) === 0040000 && ($s['mode'] & 0022) === 0, 'unsafe_directory');
    }
}
function labPrivateDir(string $path): void {
    labParents(dirname($path));
    if (!file_exists($path) && !is_link($path)) { labRequire(@mkdir($path, 0700), 'private_directory_failed'); }
    labParents($path); $s = lstat($path); labRequire(($s['mode'] & 07777) === 0700, 'unsafe_private_directory');
}
function labRead(string $path, int $mode = 0600, int $max = 10485760): string {
    labParents(dirname($path)); $before = labStat($path, $mode);
    $bytes = @file_get_contents($path, false, null, 0, $max + 1);
    $after = labStat($path, $mode); unset($before['atime'], $before[8], $after['atime'], $after[8]);
    labRequire(is_string($bytes) && strlen($bytes) <= $max && $before === $after, 'file_read_failed'); return $bytes;
}
function labReadConfig(): string {
    $cf = realpath(g_get('cf_conf_path')); labRequire(is_string($cf), 'configuration_path_unavailable'); labParents($cf);
    $path = $cf . '/config.xml'; clearstatcache(true, $path); $mode = labConfigMode(@lstat($path));
    return labRead($path, $mode, 10485760);
}
function labWrite(string $path, string $bytes, bool $replace = false): void {
    labParents(dirname($path));
    if (file_exists($path) || is_link($path)) { labRequire($replace, 'private_file_exists'); labStat($path, 0600); }
    $tmp = $path . '.tmp-' . bin2hex(random_bytes(12)); $h = @fopen($tmp, 'xb');
    try {
        labRequire(is_resource($h) && chmod($tmp, 0600) && fwrite($h, $bytes) === strlen($bytes) && fflush($h) && fsync($h), 'private_write_failed');
        fclose($h); $h = false; labRequire(rename($tmp, $path), 'private_rename_failed');
    } finally { if (is_resource($h)) { fclose($h); } if (is_file($tmp)) { unlink($tmp); } }
}
function labJson(string $path): array {
    $value = json_decode(labRead($path, 0600, 65536), true, 16, JSON_THROW_ON_ERROR);
    labRequire(is_array($value), 'invalid_private_record'); return $value;
}
function labRule(): array {
    return ['type'=>'pass', 'interface'=>'wan', 'ipprotocol'=>'inet', 'protocol'=>'icmp', 'icmptype'=>'echoreq',
        'source'=>['address'=>'198.51.100.129'], 'destination'=>['network'=>'wanip'], 'statetype'=>'none', 'log'=>'',
        'descr'=>ARTEX_LAB_MARKER, 'tracker'=>ARTEX_LAB_TRACKER];
}
/* Pure transformation: all unrelated rules and user entries remain intact. */
function labTransform(array $cfg, string $uuid, array $op, string $newHash): array {
    $ifs = $cfg['interfaces'] ?? []; $keys = array_keys($ifs); sort($keys);
    labRequire($keys === ['lan','wan'] && ($ifs['wan']['if'] ?? '') === 'hn0' && ($ifs['lan']['if'] ?? '') === 'hn1', 'two_interface_lab_required');
    $prior = $cfg['installedpackages']['artexaddonlab']['config'][0] ?? null;
    $initialDhcp = $prior === null && ($ifs['wan']['ipaddr'] ?? '') === 'dhcp';
    labRequire((in_array($ifs['wan']['ipaddr'] ?? '', ['', '198.51.100.130'], true) || $initialDhcp) && in_array($ifs['lan']['ipaddr'] ?? '', ['192.168.1.1', '192.0.2.130'], true), 'foreign_interface_address');
    foreach ($ifs as $name => $if) {
        $initialDhcp6 = $name === 'wan' && $initialDhcp && ($if['ipaddrv6'] ?? '') === 'dhcp6';
        labRequire(in_array($if['gateway'] ?? '', ['', 'none'], true) && in_array($if['gatewayv6'] ?? '', ['', 'none'], true) && (in_array($if['ipaddrv6'] ?? '', ['', 'none'], true) || $initialDhcp6), 'external_gateway_or_ipv6');
    }
    $gatewayItems = $cfg['gateways']['gateway_item'] ?? [];
    if (!empty($gatewayItems)) {
        $gateway = is_array($gatewayItems) && count($gatewayItems) === 1 ? reset($gatewayItems) : null;
        labRequire($initialDhcp && ($ifs['wan']['ipaddrv6'] ?? '') === 'dhcp6' && is_array($gateway) &&
            ($gateway['name'] ?? '') === 'WAN_DHCP6' && ($gateway['interface'] ?? '') === 'wan' &&
            ($gateway['gateway'] ?? null) === '' && ($gateway['ipprotocol'] ?? '') === 'inet6', 'external_routing_configured');
        unset($cfg['gateways']['gateway_item']);
        foreach (['defaultgw4','defaultgw6'] as $label) { if (($cfg['gateways'][$label] ?? '') === 'WAN_DHCP6') { unset($cfg['gateways'][$label]); } }
    }
    labRequire(empty($cfg['staticroutes']['route']), 'external_routing_configured');
    $marker = ['schema'=>'1', 'hostuuid'=>$uuid, 'uid'=>(string)$op['uid']];
    labRequire($prior === null || $prior === $marker, 'lab_marker_collision');
    $users = $cfg['system']['user'] ?? []; $found = null;
    foreach ($users as $i => $user) {
        if (($user['name'] ?? '') === 'artex_lab') { labRequire($found === null, 'duplicate_lab_user'); $found = $i; }
        elseif ((string)($user['uid'] ?? '') === (string)$op['uid']) { labRequire(false, 'lab_uid_collision'); }
    }
    foreach (($cfg['system']['group'] ?? []) as $group) {
        labRequire(!in_array((string)$op['uid'], array_map('strval', (array)($group['member'] ?? [])), true), 'lab_group_membership_refused');
    }
    labRequire(($prior !== null) === ($found !== null), 'lab_user_collision');
    if ($found !== null) {
        $newHash = $users[$found]['bcrypt-hash'] ?? '';
        labRequire(password_verify($op['password'], $newHash), 'lab_credentials_changed');
    }
    $info = password_get_info($newHash);
    labRequire(($info['algoName'] ?? '') === 'bcrypt' && ($info['options']['cost'] ?? 0) === 12, 'bcrypt12_required');
    $entry = ['name'=>'artex_lab', 'uid'=>(string)$op['uid'], 'scope'=>'user', 'descr'=>ARTEX_LAB_MARKER,
        'bcrypt-hash'=>$newHash, 'priv'=>['page-artex-noc-read', 'page-artex-noc-write']];
    if ($found === null) { $users[] = $entry; } else { labRequire($users[$found] === $entry, 'lab_user_changed'); }
    $rules = $cfg['filter']['rule'] ?? []; if ($rules === '') { $rules = []; } labRequire(is_array($rules), 'invalid_rules'); $owned = 0;
    foreach ($rules as $rule) {
        if (($rule['descr'] ?? '') === ARTEX_LAB_MARKER || (string)($rule['tracker'] ?? '') === ARTEX_LAB_TRACKER) {
            labRequire($prior !== null && $rule === labRule() && ++$owned === 1, 'lab_rule_collision');
        }
    }
    labRequire(($prior !== null) === ($owned === 1), 'lab_rule_missing');
    if ($owned === 0) { $rules[] = labRule(); }
    foreach (['wan'=>['198.51.100.130','hn0'], 'lan'=>['192.0.2.130','hn1']] as $name => [$ip,$device]) {
        $cfg['interfaces'][$name]['ipaddr'] = $ip; $cfg['interfaces'][$name]['subnet'] = '30'; $cfg['interfaces'][$name]['enable'] = '';
        foreach (['disabled','gateway','gatewayv6','ipaddrv6','subnetv6'] as $key) { unset($cfg['interfaces'][$name][$key]); }
    }
    unset($cfg['interfaces']['wan']['blockpriv'], $cfg['interfaces']['wan']['blockbogons']);
    unset($cfg['dhcpd']['wan']['enable'], $cfg['dhcpdv6']['wan']['enable'], $cfg['dhcpd']['lan']['enable'], $cfg['dhcpdv6']['lan']['enable']);
    $cfg['system']['user'] = $users; $cfg['system']['nextuid'] = (string)max((int)($cfg['system']['nextuid'] ?? 2000), (int)$op['uid'] + 1);
    $cfg['filter']['rule'] = $rules; $cfg['installedpackages']['artexaddonlab']['config'][0] = $marker;
    $cfg['installedpackages']['artex']['config'][0]['enabled'] = 'yes'; $cfg['installedpackages']['artex']['config'][0]['profile'] = 'light'; return $cfg;
}
function labMigration(string $uuid): int {
    $dir = '/usr/local/share/pfsense-ligth-lab'; labParents($dir); $lockPath = $dir . '/.gateway.lock';
    if (file_exists($lockPath) || is_link($lockPath)) { labStat($lockPath, 0600); }
    $h = fopen($lockPath, 'c'); labRequire(is_resource($h) && flock($h, LOCK_EX | LOCK_NB), 'lab_install_busy'); labStat($lockPath, 0600);
    try {
        $raw = labRead($dir . '/gateway-files.json', 0600, 65536); $files = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        $known = ['/usr/local/pkg/artex_config.php','/usr/local/pkg/artex_pf.php','/usr/local/pkg/artex_noc.inc','/usr/local/pkg/priv/artex_noc.priv.inc',
            '/usr/local/www/artex_noc.php','/usr/local/www/artex_noc_api.php','/usr/local/www/artex-noc/connected.html','/usr/local/www/artex-noc/connected.js',
            '/usr/local/www/artex-noc/connected.css','/usr/local/www/artex-noc/dashboard.css'];
        labRequire(is_array($files), 'invalid_gateway_registry'); $keys = array_keys($files); sort($keys); sort($known);
        labRequire($keys === $known, 'foreign_registry_entry');
        foreach ($files as $sha) { labRequire(is_string($sha) && preg_match('/^[a-f0-9]{64}$/D', $sha) === 1, 'invalid_registered_hash'); }
        $journal = ARTEX_LAB_PRIVATE . '/migration.json'; $backups = ARTEX_LAB_PRIVATE . '/gateway-backups';
        $record = ['schema'=>1, 'hostuuid'=>$uuid, 'registrySha256'=>hash('sha256', $raw), 'files'=>$files, 'complete'=>false]; labPrivateDir($backups);
        if (file_exists($journal) || is_link($journal)) {
            $previous = labJson($journal); labRequire(is_bool($previous['complete'] ?? null), 'invalid_migration_journal');
            $complete = $previous['complete']; $previous['complete'] = false; labRequire($previous === $record, 'migration_journal_conflict');
            if ($complete) { return 0; }
        }
        else {
            foreach ($files as $path => $sha) { labRequire(hash_equals($sha, hash('sha256', labRead($path, 0644, 1048576))), 'gateway_file_changed'); }
            foreach ($files as $path => $sha) { labWrite($backups . '/' . hash('sha256', $path), labRead($path, 0644, 1048576)); }
            labWrite($journal, json_encode($record, JSON_THROW_ON_ERROR));
        }
        foreach ($files as $path => $sha) { labRequire(hash_equals($sha, hash('sha256', labRead($backups . '/' . hash('sha256', $path), 0600, 1048576))), 'migration_backup_changed'); }
        $removed = 0;
        foreach ($files as $path => $sha) {
            labParents(dirname($path));
            if (!file_exists($path) && !is_link($path)) { continue; }
            labRequire(hash_equals($sha, hash('sha256', labRead($path, 0644, 1048576))), 'gateway_file_changed');
            labRequire(unlink($path), 'gateway_delete_failed'); $removed++;
        }
        $record['complete'] = true; labWrite($journal, json_encode($record, JSON_THROW_ON_ERROR), true); return $removed;
    } finally { if (is_resource($h)) { flock($h, LOCK_UN); fclose($h); } }
}
function labArchiveState(string $bytes): string {
    labRequire(strlen($bytes) > 0 && strlen($bytes) <= 1048576, 'archive_state_size');
    try { $state = json_decode($bytes, true, 32, JSON_THROW_ON_ERROR); }
    catch (JsonException $e) { labRequire(false, 'archive_state_json'); }
    labRequire(is_array($state) && ($state['version'] ?? null) === 1 && ($state['mode'] ?? '') === 'synthetic_lab', 'archive_state_provenance');
    return hash('sha256', $bytes);
}
function labArchiveRecord(string $uuid, string $sha, int $bytes, string $phase): array {
    labRequire($uuid === ARTEX_LAB_ARCHIVE_UUID && preg_match('/^[a-f0-9]{64}$/D', $sha) === 1 && $bytes > 0 && $bytes <= 1048576 && in_array($phase, ['prepared','complete'], true), 'archive_receipt_invalid');
    return ['schemaVersion'=>1, 'hostuuid'=>$uuid, 'mode'=>'synthetic_lab', 'source'=>'noc-defense-state.json',
        'archive'=>'noc-defense-state.synthetic_lab.json', 'sha256'=>$sha, 'bytes'=>$bytes, 'phase'=>$phase];
}
function labArchiveValidateReceipt(array $record, string $uuid, string $sha, int $bytes): void {
    labRequire($record === labArchiveRecord($uuid, $sha, $bytes, (string)($record['phase'] ?? '')), 'archive_receipt_conflict');
}
function labArchiveBaseline(string $table): void {
    $addresses = preg_split('/\s+/', trim($table), -1, PREG_SPLIT_NO_EMPTY); sort($addresses, SORT_STRING);
    labRequire($addresses === ['100::dead:beef','127.0.0.2'], 'archive_pf_effects_present');
}
function labExistingLock(string $path) {
    labParents(dirname($path)); $before = labStat($path, 0600); $h = @fopen($path, 'r+b');
    try {
        labRequire(is_resource($h), 'archive_lock_open'); $opened = fstat($h);
        labRequire($opened['dev'] === $before['dev'] && $opened['ino'] === $before['ino'] && flock($h, LOCK_EX | LOCK_NB), 'archive_service_or_store_busy');
        $after = labStat($path, 0600); labRequire($after['dev'] === $opened['dev'] && $after['ino'] === $opened['ino'], 'archive_lock_replaced'); return $h;
    } catch (Throwable $e) { if (is_resource($h)) { fclose($h); } throw $e; }
}
function labArchiveTool(string $path): void {
    labParents(dirname($path)); clearstatcache(true, $path); $s = @lstat($path);
    labRequire(is_array($s) && $s['uid'] === 0 && ($s['mode'] & 0170000) === 0100000 && ($s['mode'] & 07022) === 0 && $s['nlink'] === 1, 'archive_untrusted_tool');
}
function labArchiveCommand(string $operation): string {
    $commands = ['expire'=>['/usr/local/sbin/artexd','--expire-once'], 'verify'=>['/usr/local/bin/php','/usr/local/pkg/artex_pf.php']];
    foreach (ARTEX_LAB_PF_ALIASES as $alias) { $commands[$alias] = ['/sbin/pfctl','-t',$alias,'-T','show']; }
    labRequire(isset($commands[$operation]), 'archive_command_refused'); labArchiveTool($commands[$operation][0]);
    if ($operation === 'verify') { labArchiveTool('/usr/local/pkg/artex_pf.php'); }
    $process = proc_open($commands[$operation], [['pipe','r'],['pipe','w'],['pipe','w']], $pipes, '/', ['PATH'=>'/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin','LC_ALL'=>'C','GOMEMLIMIT'=>'96MiB']);
    labRequire(is_resource($process), 'archive_command_start'); $out = ''; $err = ''; $exit = -1;
    try {
        if ($operation === 'verify') { labRequire(fwrite($pipes[0], '{"operation":"verify"}') === 22, 'archive_command_input'); }
        fclose($pipes[0]); stream_set_blocking($pipes[1], false); stream_set_blocking($pipes[2], false); $deadline = microtime(true) + 25;
        do {
            $out .= stream_get_contents($pipes[1]); $err .= stream_get_contents($pipes[2]);
            labRequire(strlen($out) <= 8192 && strlen($err) <= 8192 && microtime(true) < $deadline, 'archive_command_limit');
            $status = proc_get_status($process); if (!$status['running']) { $exit = $status['exitcode']; break; } usleep(20000);
        } while (true);
        $out .= stream_get_contents($pipes[1]); $err .= stream_get_contents($pipes[2]);
        labRequire($exit === 0 && strlen($out) <= 8192 && strlen($err) <= 8192, 'archive_command_failed'); return $out;
    } finally {
        $status = proc_get_status($process); if ($status['running']) { proc_terminate($process, 9); }
        foreach ($pipes as $pipe) { if (is_resource($pipe)) { fclose($pipe); } } proc_close($process);
    }
}
function labArchiveSyncDirectory(string $path): void {
    $h = @fopen($path, 'r'); try { labRequire(is_resource($h) && fsync($h), 'archive_directory_sync'); } finally { if (is_resource($h)) { fclose($h); } }
}
function labArchiveSynthetic(string $uuid): array {
    labRequire($uuid === ARTEX_LAB_ARCHIVE_UUID, 'archive_lab_uuid_required');
    $dir = '/usr/local/share/pfsense-ligth-lab'; labParents($dir); $supervisor = labExistingLock($dir . '/.supervisor.lock'); $noc = null;
    $source = $dir . '/noc-defense-state.json'; $archiveDir = $dir . '/addon-lab-synthetic-archive';
    $archive = $archiveDir . '/noc-defense-state.synthetic_lab.json'; $receipt = $archiveDir . '/receipt.json'; $record = null;
    try {
        if (file_exists($archiveDir) || is_link($archiveDir)) {
            labPrivateDir($archiveDir); $record = labJson($receipt);
            if (file_exists($archive) || is_link($archive)) {
                labRequire(!file_exists($source) && !is_link($source), 'archive_target_collision');
                $noc = labExistingLock($dir . '/.noc.lock'); labRequire(!file_exists($source) && !is_link($source), 'archive_source_reappeared');
                $bytes = labRead($archive, 0600, 1048576); $sha = labArchiveState($bytes);
                labArchiveValidateReceipt($record, $uuid, $sha, strlen($bytes));
                if ($record['phase'] === 'prepared') { $record['phase'] = 'complete'; labWrite($receipt, json_encode($record, JSON_THROW_ON_ERROR), true); labArchiveSyncDirectory($archiveDir); }
                return ['ok'=>true, 'archived'=>true, 'alreadyArchived'=>true, 'receiptPath'=>$receipt, 'sha256'=>$sha, 'rebootRequired'=>false];
            }
            labRequire(($record['phase'] ?? '') === 'prepared', 'archive_receipt_without_archive');
        }
        $before = labStat($source, 0600); $bytes = labRead($source, 0600, 1048576); $sha = labArchiveState($bytes);
        if ($record !== null) { labArchiveValidateReceipt($record, $uuid, $sha, strlen($bytes)); }
        labArchiveSyncDirectory($dir);
        labRequire(trim(labArchiveCommand('expire')) === 'owned_effects_expired; analysis_not_started; new_blocks_not_admitted', 'archive_expiry_unverified');
        $noc = labExistingLock($dir . '/.noc.lock'); $after = labStat($source, 0600); $current = labRead($source, 0600, 1048576);
        labRequire($before['dev'] === $after['dev'] && $before['ino'] === $after['ino'] && hash_equals($sha, labArchiveState($current)), 'archive_state_changed');
        $verified = json_decode(labArchiveCommand('verify'), true, 8, JSON_THROW_ON_ERROR);
        labRequire($verified === ['ok'=>true,'kernelVerified'=>true,'aliases'=>3,'mode'=>'defense'], 'archive_pf_verify_failed');
        foreach (ARTEX_LAB_PF_ALIASES as $alias) { labArchiveBaseline(labArchiveCommand($alias)); }
        if ($record === null) {
            labRequire(!file_exists($archiveDir) && !is_link($archiveDir), 'archive_directory_collision'); labPrivateDir($archiveDir);
            $record = labArchiveRecord($uuid, $sha, strlen($current), 'prepared'); labWrite($receipt, json_encode($record, JSON_THROW_ON_ERROR)); labArchiveSyncDirectory($archiveDir); labArchiveSyncDirectory($dir);
        }
        labRequire(!file_exists($archive) && !is_link($archive) && hash_equals($sha, hash('sha256', labRead($source, 0600, 1048576))), 'archive_target_or_source_changed');
        labRequire(stat($dir)['dev'] === stat($archiveDir)['dev'] && rename($source, $archive), 'archive_rename_failed');
        labArchiveSyncDirectory($archiveDir); labArchiveSyncDirectory($dir);
        labRequire(hash_equals($sha, hash('sha256', labRead($archive, 0600, 1048576))) && !file_exists($source) && !is_link($source), 'archive_readback_failed');
        $record['phase'] = 'complete'; labWrite($receipt, json_encode($record, JSON_THROW_ON_ERROR), true); labArchiveSyncDirectory($archiveDir);
        return ['ok'=>true, 'archived'=>true, 'alreadyArchived'=>false, 'receiptPath'=>$receipt, 'sha256'=>$sha, 'rebootRequired'=>false];
    } finally { if (is_resource($noc)) { fclose($noc); } fclose($supervisor); }
}
// Including this file exposes pure validation functions, never native actions.
if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') !== __FILE__) { return; }
ini_set('display_errors', '0'); ini_set('log_errors', '0'); umask(0077); ob_start(); $done = false; $GLOBALS['artexAddonLabReason'] = 'native_error';
register_shutdown_function(static function () use (&$done): void { if (!$done) { while (ob_get_level() > 0) { ob_end_clean(); } echo "{\"ok\":false,\"error\":\"lab_preparation_failed\"}\n"; } });
try {
    labRequire(PHP_SAPI === 'cli' && function_exists('posix_geteuid') && posix_geteuid() === 0 && $argc === 3, 'root_cli_and_uuid_required');
    [$script,$action,$uuid] = $argv;
    labRequire(in_array($action, ['--configure','--migrate-files','--archive-synthetic-state'], true) && preg_match('/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/D', $uuid) === 1, 'invalid_action_or_uuid');
    if ($action === '--archive-synthetic-state') { labRequire($uuid === ARTEX_LAB_ARCHIVE_UUID, 'archive_lab_uuid_required'); }
    labRequire(PHP_OS_FAMILY === 'BSD' && php_uname('m') === 'amd64' && trim(file_get_contents('/etc/platform')) === 'pfSense' && in_array(trim(file_get_contents('/etc/version')), ['2.9.2','2.9.2-RELEASE'], true), 'ce292_amd64_required');
    require_once('/etc/inc/util.inc');
    labRequire(function_exists('get_single_sysctl') && get_single_sysctl('kern.hostuuid') === $uuid, 'hostuuid_mismatch');
    require_once('/etc/inc/config.inc');
    labPrivateDir(ARTEX_LAB_PRIVATE); $ownLock = ARTEX_LAB_PRIVATE . '/.prepare.lock';
    if (file_exists($ownLock) || is_link($ownLock)) { labStat($ownLock, 0600); }
    $own = fopen($ownLock, 'c'); labRequire(is_resource($own) && flock($own, LOCK_EX | LOCK_NB), 'lab_preparation_busy'); labStat($ownLock, 0600);
    if ($action === '--archive-synthetic-state') { $result = labArchiveSynthetic($uuid); }
    elseif ($action === '--migrate-files') { $result = ['ok'=>true, 'removedFiles'=>labMigration($uuid), 'rebootRequired'=>false]; }
    else {
        $native = lock('config', LOCK_EX | LOCK_NB); labRequire(is_resource($native), 'native_config_busy');
        try {
            $cf = realpath(g_get('cf_conf_path')); labRequire(is_string($cf), 'configuration_path_unavailable');
            $bytes = labReadConfig(); $config = parse_xml_config($cf . '/config.xml', [g_get('xml_rootobj')]); labRequire(is_array($config), 'invalid_native_configuration');
            $credential = ARTEX_LAB_PRIVATE . '/operator.json'; $originalSha = hash('sha256', $bytes);
            if (file_exists($credential) || is_link($credential)) { $op = labJson($credential); }
            else {
                labRequire(posix_getpwnam('artex_lab') === false, 'system_username_collision');
                $uid = max(2000, (int)($config['system']['nextuid'] ?? 2000)); $used = array_map('strval', array_column($config['system']['user'] ?? [], 'uid'));
                while ($uid < 65534 && (in_array((string)$uid, $used, true) || posix_getpwuid($uid) !== false)) { $uid++; }
                labRequire($uid < 65534, 'no_free_uid');
                $op = ['schema'=>1, 'hostuuid'=>$uuid, 'username'=>'artex_lab', 'uid'=>(string)$uid, 'password'=>bin2hex(random_bytes(32)), 'originalConfigSha256'=>$originalSha];
            }
            labRequire(($op['schema'] ?? 0) === 1 && ($op['hostuuid'] ?? '') === $uuid && ($op['username'] ?? '') === 'artex_lab' && ctype_digit($op['uid'] ?? '') && (int)$op['uid'] >= 2000 && (int)$op['uid'] < 65534 && preg_match('/^[a-f0-9]{64}$/D', $op['password'] ?? '') === 1, 'invalid_operator_record');
            $marked = isset($config['installedpackages']['artexaddonlab']['config'][0]);
            labRequire($marked || ($op['originalConfigSha256'] ?? '') === $originalSha, 'configuration_changed_after_preparation');
            $account = posix_getpwnam('artex_lab'); $uidAccount = posix_getpwuid((int)$op['uid']);
            labRequire(($account === false || ($marked && (string)$account['uid'] === $op['uid'] && $account['shell'] === '/sbin/nologin')) && ($uidAccount === false || ($marked && $uidAccount['name'] === 'artex_lab')), 'system_account_collision_or_shell');
            $next = labTransform($config, $uuid, $op, password_hash($op['password'], PASSWORD_BCRYPT, ['cost'=>12]));
            if ($next !== $config) {
                $backup = ARTEX_LAB_PRIVATE . '/config-before-' . $originalSha . '.xml';
                if (!file_exists($backup) && !is_link($backup)) { labWrite($backup, $bytes); } else { labRequire(hash_equals($originalSha, hash('sha256', labRead($backup))), 'config_backup_changed'); }
                if (!file_exists($credential)) { labWrite($credential, json_encode($op, JSON_THROW_ON_ERROR)); }
                labRequire(hash_equals($originalSha, hash('sha256', labReadConfig())), 'configuration_changed_before_write');
                unlock($native); $native = null;
                // Native API acquires its own config lock; no second outer flock.
                labRequire(hash_equals($originalSha, hash('sha256', labReadConfig())), 'configuration_changed_before_write');
                $config = $next; $written = write_config(ARTEX_LAB_MARKER . ' -NoReMoTeBaCkUp', false, true);
                labRequire($written !== false && $written !== -1, 'native_config_write_failed');
                $native = lock('config', LOCK_EX | LOCK_NB); labRequire(is_resource($native), 'native_config_readback_busy');
                $readback = parse_xml_config($cf . '/config.xml', [g_get('xml_rootobj')]);
                labRequire(get_single_sysctl('kern.hostuuid') === $uuid && is_array($readback) && labTransform($readback, $uuid, $op, '') === $readback, 'native_config_readback_failed');
            }
            $result = ['ok'=>true, 'credentialPath'=>$credential, 'dashboardUrl'=>'https://192.0.2.130/artex_noc.php', 'rebootRequired'=>true];
        } finally { if (is_resource($native)) { unlock($native); } }
    }
    while (ob_get_level() > 0) { ob_end_clean(); } $done = true; echo json_encode($result, JSON_THROW_ON_ERROR) . "\n";
} catch (Throwable $e) {
    while (ob_get_level() > 0) { ob_end_clean(); } $done = true;
    echo json_encode(['ok'=>false, 'error'=>'lab_preparation_refused', 'reason'=>$GLOBALS['artexAddonLabReason'],
        'exceptionType'=>get_class($e), 'file'=>basename($e->getFile()), 'line'=>$e->getLine()], JSON_THROW_ON_ERROR) . "\n"; exit(1);
}
