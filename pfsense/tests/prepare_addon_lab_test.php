<?php
/* Pure configuration tests; no pfSense imports, file writes, or host mutations. */
declare(strict_types=1);
require_once(__DIR__ . '/prepare-addon-lab.php');
$checks = 0;
function expectLab(bool $ok, string $message): void { global $checks; if (!$ok) { throw new RuntimeException($message); } $checks++; }
function refuseLab(callable $call, string $message): void {
    try { $call(); } catch (RuntimeException $e) { expectLab(true, $message); return; }
    throw new RuntimeException($message . '_accepted');
}
$uuid = '12345678-1234-1234-1234-123456789abc';
$op = ['uid'=>'2001', 'password'=>str_repeat('a',64)];
$hash = password_hash($op['password'], PASSWORD_BCRYPT, ['cost'=>12]);
$originalRule = ['type'=>'pass', 'interface'=>'lan', 'source'=>['network'=>'lan'], 'destination'=>['any'=>''], 'descr'=>'Existing LAN rule'];
$admin = ['name'=>'admin', 'uid'=>'0', 'bcrypt-hash'=>'untouched'];
$cfg = ['interfaces'=>['wan'=>['if'=>'hn0', 'ipaddr'=>'', 'blockpriv'=>'', 'blockbogons'=>''],
    'lan'=>['if'=>'hn1', 'ipaddr'=>'192.168.1.1', 'subnet'=>'24', 'blockpriv'=>'preserved']],
    'system'=>['user'=>[$admin], 'nextuid'=>'2001'], 'filter'=>['rule'=>[$originalRule]], 'dhcpd'=>['lan'=>['enable'=>'']]];
$next = labTransform($cfg, $uuid, $op, $hash);
expectLab($next['system']['user'][0] === $admin, 'existing_admin_preserved');
expectLab($next['filter']['rule'] === [labRule(), $originalRule], 'only_owned_rule_added_others_preserved');
expectLab($next['interfaces']['wan']['ipaddr'] === '198.51.100.130' && $next['interfaces']['lan']['ipaddr'] === '192.0.2.130' && $next['interfaces']['wan']['subnet'] === '30', 'isolated_static_addresses');
expectLab(!isset($next['interfaces']['wan']['blockpriv'], $next['interfaces']['wan']['blockbogons']) && $next['interfaces']['lan']['blockpriv'] === 'preserved', 'only_wan_special_blocks_removed');
expectLab($next['system']['user'][1]['priv'] === ['page-artex-noc-read','page-artex-noc-write'] && $next['system']['nextuid'] === '2002', 'dedicated_privileges_and_nextuid');
expectLab(!isset($next['dhcpd']['lan']['enable']) && $next['installedpackages']['artex']['config'][0] === ['enabled'=>'yes','profile'=>'light'], 'dhcp_disabled_and_light_profile_enabled');
expectLab(labTransform($next, $uuid, $op, '') === $next, 'idempotent_without_password_rotation');
$mutations = [
    static function (array &$c): void { $c['interfaces']['wan']['ipaddr'] = 'dhcp'; },
    static function (array &$c): void { $c['interfaces']['wan']['ipaddr'] = '203.0.113.7'; },
    static function (array &$c): void { $c['interfaces']['wan']['if'] = 'em0'; },
    static function (array &$c): void { $c['interfaces']['opt1'] = ['if'=>'hn2']; },
    static function (array &$c): void { $c['interfaces']['wan']['gateway'] = 'external'; },
    static function (array &$c): void { $c['interfaces']['wan']['ipaddrv6'] = 'dhcp6'; },
    static function (array &$c): void { $c['gateways']['gateway_item'][] = ['name'=>'external']; },
    static function (array &$c): void { $c['system']['user'][] = ['name'=>'artex_lab','uid'=>'2200']; },
    static function (array &$c): void { $c['system']['user'][] = ['name'=>'foreign','uid'=>'2001']; },
    static function (array &$c): void { $c['system']['group'][] = ['name'=>'admins','member'=>['2001']]; },
    static function (array &$c): void { $c['filter']['rule'][] = ['tracker'=>ARTEX_LAB_TRACKER]; },
];
foreach ($mutations as $i => $mutation) { $bad = $cfg; $mutation($bad); refuseLab(static fn() => labTransform($bad, $uuid, $op, $hash), 'foreign_configuration_' . $i); }
$bad = $next; $bad['filter']['rule'][0]['destination'] = ['any'=>''];
refuseLab(static fn() => labTransform($bad, $uuid, $op, $hash), 'owned_rule_tampering');
$bad = $next; $bad['system']['user'][1]['priv'][] = 'user-shell-access';
refuseLab(static fn() => labTransform($bad, $uuid, $op, $hash), 'owned_user_privilege_tampering');
refuseLab(static fn() => labTransform($next, 'ffffffff-ffff-ffff-ffff-ffffffffffff', $op, $hash), 'foreign_uuid_marker');
echo json_encode(['ok'=>true, 'checks'=>$checks, 'nativeIntegrationTested'=>false], JSON_THROW_ON_ERROR) . "\n";
