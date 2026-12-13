<?php
/* Pure gateway/privilege contract tests. Native authentication is NOT stub-proven. */
declare(strict_types=1);
require_once(__DIR__ . '/../artex_noc.inc');

$checks = 0;
function check(bool $condition, string $message): void {
    global $checks;
    if (!$condition) {
        throw new RuntimeException($message);
    }
    $checks++;
}
function rejects(callable $operation, int $status, string $message): void {
    try {
        $operation();
    } catch (ArtexNocError $e) {
        check($e->status === $status, $message . ': status');
        return;
    }
    throw new RuntimeException($message . ': accepted');
}

/* Only these native privilege helpers are stubbed. session_auth and CSRF are
 * intentionally not reimplemented here or claimed to have been validated. */
function getUserEntry($name): array {
    return ['item' => ['name' => $name, 'uid' => $GLOBALS['test_uid']]];
}
function isAdminUID($name): bool {
    return $GLOBALS['test_uid'] === 0;
}
function userHasPrivilege($user, $priv): bool {
    return in_array($priv, $GLOBALS['test_privileges'], true);
}

$GLOBALS['test_uid'] = 2001;
$GLOBALS['test_privileges'] = [];
$_SESSION = ['Logged_In' => 'True', 'Username' => 'operator'];
rejects(static fn() => artex_noc_actor(), 403, 'unprivileged user');
$GLOBALS['test_privileges'] = ['page-system-login-logout'];
rejects(static fn() => artex_noc_actor(), 403, 'generic login privilege grants no NOC access');
$GLOBALS['test_privileges'] = ['page-artex-noc-read'];
$reader = artex_noc_actor();
check($reader === ['name' => 'operator', 'canRead' => true, 'canWrite' => false], 'read-only identity');
$_POST = ['actor' => ['name' => 'admin', 'canWrite' => true], 'canWrite' => true];
check(artex_noc_actor() === $reader, 'request identity cannot override native session');
$GLOBALS['test_privileges'] = ['page-artex-noc-write'];
check(artex_noc_actor() === ['name' => 'operator', 'canRead' => true, 'canWrite' => true], 'dedicated writer can read and write');
$GLOBALS['test_privileges'][] = 'user-config-readonly';
check(artex_noc_actor()['canWrite'] === false, 'read-only privilege overrides dedicated writer');
$GLOBALS['test_privileges'] = ['page-all'];
check(artex_noc_actor()['canWrite'] === true, 'full native privilege');
$GLOBALS['test_privileges'] = ['page-all', 'user-config-readonly'];
check(artex_noc_actor()['canWrite'] === false, 'native read-only privilege prevents writes');
$GLOBALS['test_privileges'] = [];
$GLOBALS['test_uid'] = 0;
check(artex_noc_actor()['canWrite'] === true, 'native UID zero');
$GLOBALS['test_privileges'] = ['user-config-readonly'];
check(artex_noc_actor()['canWrite'] === false, 'read-only helper result overrides native UID zero');
$_SESSION['Logged_In'] = false;
rejects(static fn() => artex_noc_actor(), 401, 'unauthenticated session');
$_SESSION = ['Logged_In' => 'True', 'Username' => "operator\nforged"];
rejects(static fn() => artex_noc_actor(), 401, 'invalid actor name');

$payload = '{"action":"release_temporary","blockId":"b1","expectedRevision":2,"minutes":5,"reason":"reviewed"}';
$form = artex_noc_parse_form(http_build_query(['__csrf_magic' => 'sid:opaque-token', 'payload' => $payload]));
check($form['payload'] === $payload, 'form decoding preserves payload bytes');
rejects(static fn() => artex_noc_parse_form('payload=%7B%7D&payload=%7B%7D&__csrf_magic=x'), 400, 'duplicate payload');
rejects(static fn() => artex_noc_parse_form('payload=%7B%7D&%70ayload=%7B%7D&__csrf_magic=x'), 400, 'encoded duplicate payload');
rejects(static fn() => artex_noc_parse_form('payload%5B%5D=%7B%7D&__csrf_magic=x'), 400, 'PHP array coercion');
rejects(static fn() => artex_noc_parse_form('payload=%7B%7D&__csrf_magic=x&actor=root'), 400, 'unknown form field');
rejects(static fn() => artex_noc_parse_form('payload=%QQ&__csrf_magic=x'), 400, 'invalid percent escape');
rejects(static fn() => artex_noc_parse_form('payload=%7B%7D'), 400, 'missing CSRF field');
rejects(static fn() => artex_noc_parse_form('payload=%7B%7D&__csrf_magic='), 400, 'empty CSRF field');
rejects(static fn() => artex_noc_validate_payload('[]'), 400, 'array payload');
rejects(static fn() => artex_noc_validate_payload('null'), 400, 'null payload');
rejects(static fn() => artex_noc_validate_payload('{broken'), 400, 'malformed JSON');
rejects(static fn() => artex_noc_validate_payload('{} {}'), 400, 'second JSON value');
rejects(static fn() => artex_noc_validate_payload('{"reason":"raw' . "\n" . 'newline"}'), 400, 'raw control character in JSON string');
rejects(static fn() => artex_noc_validate_payload('{"reason":"' . str_repeat('a', 16384) . '"}'), 413, 'oversized payload');
rejects(static fn() => artex_noc_parse_form(str_repeat('a', ARTEX_NOC_FORM_MAX + 1)), 413, 'oversized form');

/* Duplicate/unknown JSON fields MUST reach the Go strict decoder unchanged.
 * PHP's json_decode must never shadow keys then emit a sanitized command. */
$duplicate = '{"action":"snapshot","\u0061ction":"release_temporary","actor":{"canWrite":true},"path":"/etc/passwd"}';
$request = artex_noc_envelope($reader, $duplicate);
check(str_contains($request, '"payload":' . $duplicate . '}'), 'raw duplicate and unknown fields preserved');
$envelope = json_decode($request, true, 32, JSON_THROW_ON_ERROR);
check($envelope['actor'] === $reader && $envelope['schemaVersion'] === 1, 'authenticated envelope actor');
check(str_ends_with($request, "\n") && substr_count($request, "\n") === 1, 'one newline request frame');
check(strlen($request) < ARTEX_NOC_ENVELOPE_MAX, 'bounded envelope');
$pretty = <<<'JSON'
{
    "action" : "snapshot",
    "\u0061ction" : "release_temporary",
    "reason": "a \"quoted\" \\ value\nkept"
}
JSON;
$expectedCompact = <<<'JSON'
{"action":"snapshot","\u0061ction":"release_temporary","reason":"a \"quoted\" \\ value\nkept"}
JSON;
$compact = artex_noc_compact_payload($pretty);
check($compact === $expectedCompact, 'lexical compaction preserves duplicate escaped keys and string tokens');
$prettyRequest = artex_noc_envelope($reader, $pretty);
check(substr_count($prettyRequest, "\n") === 1, 'pretty payload has one framing newline');
check(json_decode($prettyRequest, false, 32, JSON_THROW_ON_ERROR) instanceof stdClass, 'compacted envelope remains valid JSON');
check(artex_noc_response_status(['ok' => false, 'error' => 'conflict']) === 409, 'revision conflict status');
check(artex_noc_response_status(['ok' => false, 'error' => 'forbidden']) === 403, 'authorization status');
check(artex_noc_response_status(['ok' => false, 'error' => 'internal_details']) === 503, 'unknown error fails closed');
check(artex_noc_response_status(['ok' => true]) === 200, 'success status');

echo json_encode(['ok' => true, 'checks' => $checks, 'nativeAuthenticationTested' => false], JSON_THROW_ON_ERROR) . "\n";
