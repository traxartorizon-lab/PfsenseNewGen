<?php
/* Native HTTPS/session/CSRF test in the isolated lab, not authentication stubs.
 * Temporary users exist only in the native configuration, never in pw(8).
 * Credentials and cookies remain in memory and are never printed. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || posix_geteuid() !== 0) { exit(77); }
require_once('/etc/inc/config.inc');
require_once('/etc/inc/auth.inc');
require_once('/etc/inc/priv.inc');
$labAddress = config_get_path('interfaces/lan/ipaddr');
if (!in_array($labAddress, ['192.168.1.1', '192.0.2.130'], true) || config_get_path('system/webgui/protocol') !== 'https') {
    throw new RuntimeException('fixed_https_lab_required');
}
$checks = 0;
$blockReleaseVerified = false;
function verify(bool $ok, string $stage): void {
    global $checks;
    if (!$ok) { throw new RuntimeException($stage); }
    $checks++;
}
// Pin the native webConfigurator certificate public key. The private key is
// neither accessed nor copied; self-signed CA verification is replaced by SPKI.
$ref = config_get_path('system/webgui/ssl-certref');
$pin = null;
foreach (config_get_path('cert', []) as $cert) {
    if (($cert['refid'] ?? '') === $ref) {
        $pem = base64_decode($cert['crt'], true);
        $public = $pem === false ? false : openssl_pkey_get_public($pem);
        $details = $public === false ? false : openssl_pkey_get_details($public);
        if (is_array($details) && preg_match('/-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----/s', $details['key'], $m)) {
            $der = base64_decode(preg_replace('/\s/', '', $m[1]), true);
            if ($der !== false) { $pin = 'sha256//' . base64_encode(hash('sha256', $der, true)); }
        }
    }
}
verify(is_string($pin), 'native_certificate_missing');
function client(): CurlHandle {
    global $pin;
    $c = curl_init();
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 8, CURLOPT_CONNECTTIMEOUT => 2, CURLOPT_COOKIEFILE => '',
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_PINNEDPUBLICKEY => $pin,
        CURLOPT_PROXY => '', CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_REDIR_PROTOCOLS_STR => 'https']);
    return $c;
}
function request(CurlHandle $c, string $path, ?array $form = null): array {
    global $labAddress;
    curl_setopt_array($c, [CURLOPT_URL => 'https://' . $labAddress . $path, CURLOPT_POST => $form !== null,
        CURLOPT_HTTPHEADER => str_starts_with($path, '/artex_noc_api.php') ? ['X-Requested-With: XMLHttpRequest'] : [], CURLOPT_REFERER => 'https://' . $labAddress . '/artex_noc.php']);
    if ($form !== null) { curl_setopt($c, CURLOPT_POSTFIELDS, http_build_query($form)); }
    $body = curl_exec($c);
    if ($body === false || strlen($body) > 1048576) { throw new RuntimeException('native_https_transport'); }
    return [(int) curl_getinfo($c, CURLINFO_RESPONSE_CODE), $body, (string)curl_getinfo($c,CURLINFO_CONTENT_TYPE)];
}
function csrf(string $html, bool $meta = false): string {
    $name = $meta ? 'artex-csrf' : '__csrf_magic';
    $attribute = $meta ? 'content' : 'value';
    if (class_exists('DOMDocument')) {
        $dom = new DOMDocument();
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $nodes = (new DOMXPath($dom))->query('//*[@name="' . $name . '"]');
        if ($nodes !== false && $nodes->length === 1 && $nodes[0]->hasAttribute($attribute)) {
            return $nodes[0]->getAttribute($attribute);
        }
    }
    if (!preg_match('/<(?:input|meta)\b[^>]*\bname=["\x27]' . $name . '["\x27][^>]*\b' . $attribute . '=["\x27]([^"\x27]+)["\x27]/i', $html, $m)) {
        throw new RuntimeException('native_csrf_token_missing');
    }
    return html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5, 'UTF-8');
}
function decoded(array $response): array {
    try{$value = json_decode($response[1], true, 64, JSON_THROW_ON_ERROR);}
    catch(JsonException $e){$type=preg_replace('/[^A-Za-z0-9_.;=\/-]/','_',substr($response[2]??'',0,80));throw new RuntimeException('non_json_http_'.$response[0].'_type_'.$type.'_bytes_'.strlen($response[1]).'_login_'.(str_contains($response[1],'usernamefld')?'yes':'no').'_nginx_'.(str_contains(strtolower($response[1]),'nginx')?'yes':'no').'_csrf_'.(str_contains($response[1],'CSRF check failed')?'yes':'no'));}
    verify(is_array($value), 'json_response_required');
    return $value;
}
function login(string $username, string $password, string $entry = '/index.php'): CurlHandle {
    $c = client();
    $get = request($c, $entry);
    $result = request($c, $entry, ['__csrf_magic' => csrf($get[1]), 'usernamefld' => $username, 'passwordfld' => $password, 'login' => 'Sign In']);
    verify(in_array($result[0], [200, 302], true), 'native_login_status');
    return $c;
}
$prefix = 'artexlab-' . bin2hex(random_bytes(4));
$roles = ['reader' => ['page-system-login-logout', 'page-artex-noc-read'], 'denied' => ['page-system-login-logout'],
    'writer' => ['page-artex-noc-write'], 'readonlywriter' => ['page-artex-noc-write', 'user-config-readonly'],
    'readonlyadmin' => ['page-all', 'user-config-readonly']];
$created = [];
$credentials = [];
$handles = [];
$failure = null;
$cleanupVerified = false;
try {
    $users = config_get_path('system/user', []);
    foreach ($roles as $role => $privileges) {
        $name = $prefix . '-' . $role;
        foreach ($users as $user) { verify(($user['name'] ?? '') !== $name, 'temporary_user_collision'); }
        $password = bin2hex(random_bytes(24));
        $uid = 41000 + count($created); $used = array_map('strval', array_column($users, 'uid'));
        while (in_array((string)$uid, $used, true) || posix_getpwuid($uid) !== false) { $uid++; }
        $entry = ['name' => $name, 'uid' => (string)$uid, 'scope' => 'user', 'descr' => 'Temporary ARTEX native auth verification', 'bcrypt-hash' => password_hash($password, PASSWORD_BCRYPT), 'priv' => $privileges];
        if ($role === 'writer') { verify(!userHasPrivilege($entry, 'page-all') && !userHasPrivilege($entry, 'user-shell-access'), 'dedicated_writer_has_no_shell_privilege'); }
        $users[] = $entry; $created[$name] = $entry['bcrypt-hash']; $credentials[$role] = [$name, $password];
    }
    config_set_path('system/user', $users);
    verify(write_config('ARTEX isolated native authentication test: temporary users') !== false, 'native_user_config_write');
    $anonymous = client(); $handles[] = $anonymous;
    verify(request($anonymous, '/artex_noc_api.php')[0] === 401, 'anonymous_api_denied');
    foreach ($credentials as $role => [$name, $password]) { $handles[$role] = login($name, $password, $role === 'writer' ? '/artex_noc.php' : '/index.php'); }
    verify(request($handles['denied'], '/artex_noc_api.php')[0] === 403, 'unprivileged_api_denied');
    $readerPage = request($handles['reader'], '/artex_noc.php');
    verify($readerPage[0] === 200, 'reader_page_' . $readerPage[0]);
    foreach (['dashboard.css','connected.css','connected.js'] as $asset) {
        $response=request($handles['reader'],'/artex-noc/'.$asset);
        verify($response[0]===200 && hash_equals(hash_file('sha256','/usr/local/www/artex-noc/'.$asset),hash('sha256',$response[1])), 'native_asset_'.$asset);
    }
    $readerToken = csrf($readerPage[1], true);
    verify(str_contains($readerPage[1], 'name="artex-can-write" content="false"'), 'reader_write_controls_disabled');
    $readerSnapshot = request($handles['reader'], '/artex_noc_api.php');
    $readerState=decoded($readerSnapshot);
    $safeCode=is_string($readerState['error']??null) && preg_match('/^[a-z_]{1,40}$/D',$readerState['error'])?$readerState['error']:'none';
    verify($readerSnapshot[0] === 200 && ($readerState['ok']??false) === true, 'reader_native_snapshot_'.$readerSnapshot[0].'_'.$safeCode);
    $writerPage = request($handles['writer'], '/artex_noc.php');
    verify($writerPage[0] === 200, 'writer_page_' . $writerPage[0]);
    verify(str_contains($writerPage[1], 'name="artex-can-write" content="true"'), 'dedicated_writer_controls_enabled');
    $token = csrf($writerPage[1], true);
    $snapshot = decoded(request($handles['writer'], '/artex_noc_api.php'))['snapshot'];
    // Expired historical entries cannot be released; choose only actionable blocks.
    $snapshot['blocks'] = array_values(array_filter($snapshot['blocks'], static fn(array $b): bool => ($b['status'] ?? '') === 'blocked'));
    // A missing target must still satisfy the real 64-hex BlockID contract;
    // otherwise this probes invalid_command rather than not_found.
    $block = $snapshot['blocks'][0] ?? ['id' => hash('sha256', $prefix . '-absent'), 'revision' => 1];
    $command = ['action' => 'release_temporary', 'blockId' => $block['id'], 'expectedRevision' => $block['revision'], 'minutes' => 15, 'reason' => 'Native authorized integration test', 'requestId' => $prefix . '-release'];
    $payload = json_encode($command, JSON_THROW_ON_ERROR);
    foreach (['readonlywriter', 'readonlyadmin'] as $role) {
        $page = request($handles[$role], '/artex_noc.php');
        verify($page[0] === 200 && str_contains($page[1], 'name="artex-can-write" content="false"'), $role . '_controls_disabled');
        verify(request($handles[$role], '/artex_noc_api.php', ['__csrf_magic' => csrf($page[1], true), 'payload' => $payload])[0] === 403, $role . '_mutation_denied');
    }
    verify(request($handles['reader'], '/artex_noc_api.php', ['__csrf_magic' => $readerToken, 'payload' => $payload])[0] === 403, 'reader_native_mutation_denied');
    verify(in_array(request($handles['writer'], '/artex_noc_api.php', ['payload' => $payload])[0], [400, 403], true), 'missing_csrf_denied');
    verify(request($handles['writer'], '/artex_noc_api.php', ['__csrf_magic' => 'invalid-token', 'payload' => $payload])[0] === 403, 'invalid_csrf_denied');
    $valid = request($handles['writer'], '/artex_noc_api.php', ['__csrf_magic' => $token, 'payload' => $payload]);
    if (count($snapshot['blocks']) > 0) {
        verify($valid[0] === 200 && decoded($valid)['ok'] === true, 'native_dedicated_writer_release');
        verify(request($handles['writer'], '/artex_noc_api.php', ['__csrf_magic' => $token, 'payload' => $payload])[0] === 409, 'native_replay_denied');
        $blockReleaseVerified = true;
    } else {
        $negative = decoded($valid);
        $safeError=is_string($negative['error']??null) && preg_match('/^[a-z_]{1,40}$/D',$negative['error']) ? $negative['error'] : 'none';
        verify($valid[0] === 404 && $safeError === 'not_found', 'native_writer_missing_target_'.$valid[0].'_'.$safeError);
    }
    verify(request($handles['writer'], '/artex_noc_api.php?action=release_temporary')[0] === 400, 'get_mutation_denied');
    verify(request($handles['writer'], '/artex_noc_api.php', ['__csrf_magic' => $token, 'payload' => '{"action":"snapshot","action":"snapshot"}'])[0] === 400, 'duplicate_command_denied');
    $logout = request($handles['reader'], '/index.php', ['__csrf_magic' => $readerToken, 'logout' => 'true']);
    verify(request($handles['reader'], '/artex_noc_api.php')[0] === 401, 'native_logout_revokes_session');
} catch (Throwable $e) { $failure = $e->getMessage(); }
finally {
    foreach ($handles as $c) { curl_close($c); }
    // Re-read current configuration and remove only our exact, unchanged test
    // entries. No account database or home directories were ever created.
    $users = config_get_path('system/user', []);
    $users = array_values(array_filter($users, static function (array $u) use ($created): bool {
        $name = $u['name'] ?? '';
        return !isset($created[$name]) || !hash_equals($created[$name], $u['bcrypt-hash'] ?? '');
    }));
    config_set_path('system/user', $users);
    if (write_config('ARTEX isolated native authentication test: remove temporary users') === false) { $failure = 'temporary_user_cleanup_failed'; }
    else {
        $cleanupVerified = true;
        foreach (config_get_path('system/user', []) as $u) {
            if (isset($created[$u['name'] ?? ''])) { $cleanupVerified = false; $failure = 'temporary_user_cleanup_conflict'; }
        }
    }
}
echo json_encode(['status' => $failure === null ? 'passed' : 'failed', 'stage' => $failure, 'checks' => $checks, 'nativeHTTPS' => true, 'certificatePinned' => true, 'sessionForged' => false, 'temporaryUsersRemoved' => $cleanupVerified, 'blockReleaseVerified' => $blockReleaseVerified, 'syntheticEventsCreated' => false], JSON_THROW_ON_ERROR) . "\n";
exit($failure === null ? 0 : 1);
