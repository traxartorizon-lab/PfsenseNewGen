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
$synthetic = '{"version":1,"mode":"synthetic_lab","audit":[{"reason":"preserved"}],"exceptions":[{"id":"preserved"}]}';
$syntheticSha = labArchiveState($synthetic);
expectLab($syntheticSha === hash('sha256', $synthetic), 'archive_hash_preserves_raw_history_bytes');
foreach (['{"version":1,"mode":"defense"}', '{"version":2,"mode":"synthetic_lab"}', '{"version":1}', '{broken', str_repeat('x',1048577)] as $badState) {
    refuseLab(static fn() => labArchiveState($badState), 'archive_refuses_invalid_or_non_synthetic_state');
}
foreach (['prepared','complete'] as $phase) {
    $receipt = labArchiveRecord(ARTEX_LAB_ARCHIVE_UUID, $syntheticSha, strlen($synthetic), $phase);
    labArchiveValidateReceipt($receipt, ARTEX_LAB_ARCHIVE_UUID, $syntheticSha, strlen($synthetic));
    expectLab($receipt['mode'] === 'synthetic_lab' && $receipt['phase'] === $phase, 'archive_receipt_retains_provenance');
}
refuseLab(static fn() => labArchiveRecord('ffffffff-ffff-ffff-ffff-ffffffffffff', $syntheticSha, strlen($synthetic), 'prepared'), 'archive_refuses_foreign_lab_uuid');
$receipt = labArchiveRecord(ARTEX_LAB_ARCHIVE_UUID, $syntheticSha, strlen($synthetic), 'prepared');
foreach (['hostuuid'=>'ffffffff-ffff-ffff-ffff-ffffffffffff','sha256'=>str_repeat('0',64),'source'=>'foreign.json','archive'=>'foreign.json','mode'=>'defense','phase'=>'other','bytes'=>1] as $field=>$value) {
    $collision = $receipt; $collision[$field] = $value;
    refuseLab(static fn() => labArchiveValidateReceipt($collision, ARTEX_LAB_ARCHIVE_UUID, $syntheticSha, strlen($synthetic)), 'archive_receipt_collision_' . $field);
}
$collision = $receipt; $collision['foreign'] = true;
refuseLab(static fn() => labArchiveValidateReceipt($collision, ARTEX_LAB_ARCHIVE_UUID, $syntheticSha, strlen($synthetic)), 'archive_receipt_refuses_extra_fields');
labArchiveBaseline(" 127.0.0.2\n100::dead:beef\n"); expectLab(true, 'archive_pf_sentinels_only');
foreach (['', '127.0.0.2', "127.0.0.2\n100::dead:beef\n198.51.100.129", "127.0.0.2\n100::dead:beef\n127.0.0.2"] as $table) {
    refuseLab(static fn() => labArchiveBaseline($table), 'archive_pf_nonbaseline_refused');
}
$privateStat = ['uid'=>0, 'mode'=>0100600, 'nlink'=>1];
foreach ([0600,0640,0644] as $mode) {
    $stat = $privateStat; $stat['mode'] = 0100000 | $mode;
    expectLab(labConfigMode($stat) === $mode, 'native_config_mode_' . decoct($mode));
    if ($mode !== 0600) { refuseLab(static fn() => labValidateStat($stat, 0600), 'private_rejects_config_mode_' . decoct($mode)); }
}
expectLab(labValidateStat($privateStat, 0600) === $privateStat, 'private_remains_0600');
foreach ([0000,0400,0604,0620,0646,0660,0664,0670,0675,0700,0744,01600,04644] as $mode) {
    $stat = $privateStat; $stat['mode'] = 0100000 | $mode;
    refuseLab(static fn() => labConfigMode($stat), 'config_rejects_extra_bits_' . decoct($mode));
}
foreach ([['uid',1], ['nlink',2], ['mode',0120644], ['mode',0040644]] as [$field,$value]) {
    $stat = $privateStat; $stat[$field] = $value; refuseLab(static fn() => labConfigMode($stat), 'unsafe_config_stat_' . $field);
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
expectLab($next['filter']['rule'] === [$originalRule, labRule()], 'only_owned_rule_appended_others_preserved');
expectLab($next['interfaces']['wan']['ipaddr'] === '198.51.100.130' && $next['interfaces']['lan']['ipaddr'] === '192.0.2.130' && $next['interfaces']['wan']['subnet'] === '30', 'isolated_static_addresses');
expectLab(!isset($next['interfaces']['wan']['blockpriv'], $next['interfaces']['wan']['blockbogons']) && $next['interfaces']['lan']['blockpriv'] === 'preserved', 'only_wan_special_blocks_removed');
expectLab($next['system']['user'][1]['priv'] === ['page-artex-noc-read','page-artex-noc-write'] && $next['system']['nextuid'] === '2002', 'dedicated_privileges_and_nextuid');
expectLab(!isset($next['dhcpd']['lan']['enable']) && $next['installedpackages']['artex']['config'][0] === ['enabled'=>'yes','profile'=>'light'], 'dhcp_disabled_and_light_profile_enabled');
expectLab(labTransform($next, $uuid, $op, '') === $next, 'idempotent_without_password_rotation');
$orderedCfg = $cfg; $orderedCfg['filter']['rule'][] = ['type'=>'block','tracker'=>'1900010102'];
$ordered = labTransform($orderedCfg, $uuid, $op, $hash);
expectLab($ordered['filter']['rule'] === array_merge($orderedCfg['filter']['rule'], [labRule()]), 'foreign_rule_relative_order_preserved');
$dhcpInitial = $cfg; $dhcpInitial['interfaces']['wan']['ipaddr'] = 'dhcp';
$dhcpInitial['interfaces']['wan']['ipaddrv6'] = 'dhcp6';
$fromDhcp = labTransform($dhcpInitial, $uuid, $op, $hash);
expectLab($fromDhcp === $next, 'initial_official_wan_dhcp_and_dhcp6_become_isolated_static');
expectLab(labTransform($fromDhcp, $uuid, $op, '') === $fromDhcp, 'initial_dhcp_transition_is_idempotent');
$withGateway = $dhcpInitial;
$withGateway['gateways'] = ['gateway_item'=>[['name'=>'WAN_DHCP6','interface'=>'wan','gateway'=>'','ipprotocol'=>'inet6']], 'defaultgw6'=>'WAN_DHCP6','defaultgw4'=>'none'];
$withoutGateway = labTransform($withGateway, $uuid, $op, $hash);
expectLab($withoutGateway['gateways'] === ['defaultgw4'=>'none'], 'only_initial_dynamic_dhcp6_gateway_and_its_reference_removed');
expectLab(labTransform($withoutGateway, $uuid, $op, '') === $withoutGateway, 'gateway_removal_is_idempotent');
$staticGateway = $withGateway; $staticGateway['gateways']['gateway_item'][0]['gateway'] = '198.51.100.129';
refuseLab(static fn() => labTransform($staticGateway, $uuid, $op, $hash), 'static_gateway_refused');
$extraGateway = $withGateway; $extraGateway['gateways']['gateway_item'][] = $extraGateway['gateways']['gateway_item'][0];
refuseLab(static fn() => labTransform($extraGateway, $uuid, $op, $hash), 'extra_gateway_refused');
$markedGateway = $fromDhcp; $markedGateway['gateways'] = $withGateway['gateways'];
refuseLab(static fn() => labTransform($markedGateway, $uuid, $op, $hash), 'gateway_refused_after_marker');
$markedDhcp = $fromDhcp; $markedDhcp['interfaces']['wan']['ipaddr'] = 'dhcp';
refuseLab(static fn() => labTransform($markedDhcp, $uuid, $op, $hash), 'dhcp_refused_after_marker');
$markedDhcp6 = $fromDhcp; $markedDhcp6['interfaces']['wan']['ipaddrv6'] = 'dhcp6';
refuseLab(static fn() => labTransform($markedDhcp6, $uuid, $op, $hash), 'dhcp6_refused_after_marker');
$mutations = [
    static function (array &$c): void { $c['interfaces']['wan']['ipaddr'] = 'pppoe'; },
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
$bad = $next; $bad['filter']['rule'][array_key_last($bad['filter']['rule'])]['destination'] = ['any'=>''];
refuseLab(static fn() => labTransform($bad, $uuid, $op, $hash), 'owned_rule_tampering');
$bad = $next; $bad['system']['user'][1]['priv'][] = 'user-shell-access';
refuseLab(static fn() => labTransform($bad, $uuid, $op, $hash), 'owned_user_privilege_tampering');
refuseLab(static fn() => labTransform($next, 'ffffffff-ffff-ffff-ffff-ffffffffffff', $op, $hash), 'foreign_uuid_marker');
echo json_encode(['ok'=>true, 'checks'=>$checks, 'nativeIntegrationTested'=>false], JSON_THROW_ON_ERROR) . "\n";
