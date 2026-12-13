<?php
/* Native webConfigurator gateway. This file is installed outside the web root. */
declare(strict_types=1);

const ARTEX_NOC_SOCKET = '/usr/local/share/pfsense-ligth-lab/noc.sock';
const ARTEX_NOC_PAYLOAD_MAX = 16384;
const ARTEX_NOC_ENVELOPE_MAX = 18432;
const ARTEX_NOC_RESPONSE_MAX = 1048576;
const ARTEX_NOC_FORM_MAX = 53248;

final class ArtexNocError extends RuntimeException {
    public int $status;
    public string $errorCode;

    public function __construct(int $status, string $errorCode) {
        parent::__construct($errorCode);
        $this->status = $status;
        $this->errorCode = $errorCode;
    }
}

function artex_noc_fail(int $status, string $code): never {
    throw new ArtexNocError($status, $code);
}

function artex_noc_json(int $status, array $body): never {
    $GLOBALS['artex_noc_response_done'] = true;
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    header_remove('Location');
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
    echo json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    exit;
}

/* Parse the original form, rather than PHP's duplicate-key/array coercions. */
function artex_noc_parse_form(string $raw): array {
    if (strlen($raw) > ARTEX_NOC_FORM_MAX) {
        artex_noc_fail(413, 'request_too_large');
    }
    $form = [];
    foreach (explode('&', $raw) as $part) {
        $pair = explode('=', $part, 2);
        if (count($pair) !== 2 || preg_match('/%(?![0-9A-Fa-f]{2})/', $part)) {
            artex_noc_fail(400, 'invalid_request');
        }
        $key = urldecode($pair[0]);
        if (!in_array($key, ['__csrf_magic', 'payload'], true) || array_key_exists($key, $form)) {
            artex_noc_fail(400, 'invalid_request');
        }
        $form[$key] = urldecode($pair[1]);
    }
    if (count($form) !== 2 || !isset($form['__csrf_magic'], $form['payload']) ||
        $form['__csrf_magic'] === '' || strlen($form['__csrf_magic']) > 512) {
        artex_noc_fail(400, 'invalid_request');
    }
    artex_noc_validate_payload($form['payload']);
    return $form;
}

function artex_noc_validate_payload(string $payload): void {
    if (strlen($payload) > ARTEX_NOC_PAYLOAD_MAX) {
        artex_noc_fail(413, 'request_too_large');
    }
    try {
        $decoded = json_decode($payload, false, 32, JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        artex_noc_fail(400, 'invalid_request');
    }
    if (!($decoded instanceof stdClass)) {
        artex_noc_fail(400, 'invalid_request');
    }
    /* Do NOT reconstruct the payload from $decoded. The Go safejson decoder
     * receives the original bytes and rejects duplicate and unknown fields,
     * including escaped duplicate keys, before dispatching any action. */
}

/* JSON has already passed syntax validation. Remove only insignificant JSON
 * whitespace with a string/escape state machine, preserving every token. This
 * permits pretty-printed browser JSON within the single-line RPC framing. */
function artex_noc_compact_payload(string $payload): string {
    artex_noc_validate_payload($payload);
    $compact = '';
    $inString = false;
    $escaped = false;
    for ($index = 0, $length = strlen($payload); $index < $length; $index++) {
        $character = $payload[$index];
        if ($inString) {
            $compact .= $character;
            if ($escaped) {
                $escaped = false;
            } elseif ($character === '\\') {
                $escaped = true;
            } elseif ($character === '"') {
                $inString = false;
            }
        } elseif ($character === '"') {
            $inString = true;
            $compact .= $character;
        } elseif ($character !== ' ' && $character !== "\t" && $character !== "\r" && $character !== "\n") {
            $compact .= $character;
        }
    }
    return $compact;
}

/* Call only after native session_auth()/authgui.inc has authenticated. */
function artex_noc_actor(): array {
    foreach (['getUserEntry', 'userHasPrivilege', 'isAdminUID'] as $helper) {
        if (!function_exists($helper)) {
            artex_noc_fail(503, 'unavailable');
        }
    }
    $name = $_SESSION['Username'] ?? null;
    if (($_SESSION['Logged_In'] ?? null) !== 'True' || !is_string($name) ||
        $name === '' || strlen($name) > 128 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
        artex_noc_fail(401, 'unauthenticated');
    }
    $entry = getUserEntry($name);
    $user = is_array($entry) ? ($entry['item'] ?? null) : null;
    if (!is_array($user) || ($user['name'] ?? null) !== $name) {
        artex_noc_fail(403, 'forbidden');
    }
    $admin = isAdminUID($name) === true || userHasPrivilege($user, 'page-all') === true;
    $writer = userHasPrivilege($user, 'page-artex-noc-write') === true;
    $canRead = $admin || $writer || userHasPrivilege($user, 'page-artex-noc-read') === true;
    if (!$canRead) {
        artex_noc_fail(403, 'forbidden');
    }
    $canWrite = ($admin || $writer) && !userHasPrivilege($user, 'user-config-readonly');
    return ['name' => $name, 'canRead' => $canRead, 'canWrite' => $canWrite];
}

function artex_noc_envelope(array $actor, string $payload): string {
    $payload = artex_noc_compact_payload($payload);
    $auth = json_encode(['schemaVersion' => 1, 'actor' => $actor], JSON_THROW_ON_ERROR);
    /* Embed validated raw JSON: duplicate/unknown fields survive for safejson. */
    $request = substr($auth, 0, -1) . ',"payload":' . $payload . '}';
    if (strlen($request) > ARTEX_NOC_ENVELOPE_MAX) {
        artex_noc_fail(413, 'request_too_large');
    }
    return $request . "\n";
}

function artex_noc_remaining($stream, float $deadline): void {
    $remaining = $deadline - microtime(true);
    if ($remaining <= 0) {
        artex_noc_fail(503, 'unavailable');
    }
    $seconds = (int) $remaining;
    stream_set_timeout($stream, $seconds, max(1, (int) (($remaining - $seconds) * 1000000)));
}

function artex_noc_rpc(array $actor, string $payload): array {
    if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
        artex_noc_fail(503, 'unavailable');
    }
    /* Root-owned, non-writable parents and a root-only Unix socket; no TCP,
     * caller-supplied path, shell, process, or environment-based credentials. */
    foreach (['/usr', '/usr/local', '/usr/local/share', '/usr/local/share/pfsense-ligth-lab'] as $dir) {
        $stat = @lstat($dir);
        if ($stat === false || ($stat['mode'] & 0170000) !== 0040000 ||
            $stat['uid'] !== 0 || ($stat['mode'] & 0022) !== 0) {
            artex_noc_fail(503, 'unavailable');
        }
    }
    clearstatcache(true, ARTEX_NOC_SOCKET);
    $stat = @lstat(ARTEX_NOC_SOCKET);
    if ($stat === false || ($stat['mode'] & 0170000) !== 0140000 ||
        $stat['uid'] !== 0 || ($stat['mode'] & 07777) !== 0600) {
        artex_noc_fail(503, 'unavailable');
    }
    $request = artex_noc_envelope($actor, $payload);
    $deadline = microtime(true) + 7.5;
    $stream = @stream_socket_client('unix://' . ARTEX_NOC_SOCKET, $errno, $message, 2.0, STREAM_CLIENT_CONNECT);
    if ($stream === false) {
        artex_noc_fail(503, 'unavailable');
    }
    try {
        $offset = 0;
        while ($offset < strlen($request)) {
            artex_noc_remaining($stream, $deadline);
            $sent = @fwrite($stream, substr($request, $offset));
            if ($sent === false || $sent === 0) {
                artex_noc_fail(503, 'unavailable');
            }
            $offset += $sent;
        }
        $response = '';
        while (!str_contains($response, "\n")) {
            artex_noc_remaining($stream, $deadline);
            $chunk = @fread($stream, min(8192, ARTEX_NOC_RESPONSE_MAX + 1 - strlen($response)));
            if ($chunk === false || $chunk === '' || strlen($response . $chunk) > ARTEX_NOC_RESPONSE_MAX) {
                artex_noc_fail(503, 'unavailable');
            }
            $response .= $chunk;
        }
        if (substr_count($response, "\n") !== 1 || !str_ends_with($response, "\n")) {
            artex_noc_fail(503, 'unavailable');
        }
        $result = json_decode($response, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($result) || !isset($result['ok']) || !is_bool($result['ok'])) {
            artex_noc_fail(503, 'unavailable');
        }
        return $result;
    } catch (JsonException $e) {
        artex_noc_fail(503, 'unavailable');
    } finally {
        fclose($stream);
    }
}

function artex_noc_response_status(array $result): int {
    if ($result['ok'] === true) {
        return 200;
    }
    return match ($result['error'] ?? '') {
        'unauthenticated' => 401,
        'forbidden' => 403,
        'conflict', 'stale_revision', 'replay' => 409,
        'not_found' => 404,
        'request_too_large' => 413,
        'invalid_request', 'invalid_action', 'invalid_input', 'invalid_command' => 400,
        default => 503,
    };
}
