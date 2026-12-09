<?php
/* JSON endpoint on the existing pfSense webConfigurator. No separate login. */
declare(strict_types=1);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
require_once('/usr/local/pkg/artex_noc.inc');
ob_start();
register_shutdown_function(static function (): void {
    if (empty($GLOBALS['artex_noc_response_done'])) {
        artex_noc_json(503, ['ok' => false, 'error' => 'unavailable']);
    }
});

/* auth.inc's native host/referer checks use this callback when rejecting a
 * request. Its detailed internal message is deliberately not sent as JSON. */
function display_error_form($http_code, $desc): never {
    artex_noc_json(403, ['ok' => false, 'error' => 'forbidden']);
}

/* Native csrf-magic, configured for a JSON response without HTML rewriting. */
function csrf_startup(): void {
    csrf_conf('defer', true);
    csrf_conf('rewrite', false);
    csrf_conf('allow-ip', false);
    csrf_conf('expires', 240 * 60);
}

try {
    $method = $_SERVER['REQUEST_METHOD'] ?? '';
    if (($method !== 'GET' && $method !== 'POST') || ($_SERVER['QUERY_STRING'] ?? '') !== '') {
        artex_noc_fail(400, 'invalid_request');
    }
    $payload = '{"action":"snapshot"}';
    if ($method === 'POST') {
        $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '', 2)[0]));
        if ($contentType !== 'application/x-www-form-urlencoded') {
            artex_noc_fail(400, 'invalid_request');
        }
        if (isset($_SERVER['CONTENT_LENGTH']) && (int) $_SERVER['CONTENT_LENGTH'] > ARTEX_NOC_FORM_MAX) {
            artex_noc_fail(413, 'request_too_large');
        }
        $input = fopen('php://input', 'rb');
        if ($input === false) {
            artex_noc_fail(400, 'invalid_request');
        }
        $raw = stream_get_contents($input, ARTEX_NOC_FORM_MAX + 1);
        fclose($input);
        if ($raw === false) {
            artex_noc_fail(400, 'invalid_request');
        }
        $_POST = artex_noc_parse_form($raw);
        $payload = $_POST['payload'];
    } elseif (!empty($_POST) || (int) ($_SERVER['CONTENT_LENGTH'] ?? 0) !== 0) {
        artex_noc_fail(400, 'invalid_request');
    }

    require_once('/etc/inc/phpsessionmanager.inc');
    require_once('/etc/inc/auth.inc');
    require_once('/etc/inc/config.inc');
    require_once('/etc/inc/config.lib.inc');
    require_once('/etc/inc/priv.inc');
    require_once('/etc/inc/pfsense-utils.inc');
    require_once('/usr/local/www/csrf/csrf-magic.php');
    /* Same native session validation and privilege refresh as authgui.inc.
     * API keeps JSON 401/403 instead of authgui's HTML/login redirect. */
    if (!session_auth()) {
        artex_noc_fail(401, 'unauthenticated');
    }
    phpsession_begin();
    getAllowedPages($_SESSION['Username'], $_SESSION['user_radius_attributes']);
    if (!isAllowedPage('/artex_noc_api.php')) {
        phpsession_end(true);
        artex_noc_fail(403, 'forbidden');
    }
    $actor = artex_noc_actor();
    phpsession_end(true);
    if ($method === 'POST' && (!is_string($_POST['__csrf_magic'] ?? null) || !csrf_check(false))) {
        artex_noc_fail(403, 'csrf_failed');
    }
    /* POST is reserved for administrative actions; GET can only snapshot. */
    if ($method === 'POST' && !$actor['canWrite']) {
        artex_noc_fail(403, 'forbidden');
    }
    $result = artex_noc_rpc($actor, $payload);
    artex_noc_json(artex_noc_response_status($result), $result);
} catch (ArtexNocError $e) {
    artex_noc_json($e->status, ['ok' => false, 'error' => $e->errorCode]);
} catch (Throwable $e) {
    error_log('ARTEX NOC: ' . get_class($e) . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
    artex_noc_json(503, ['ok' => false, 'error' => 'unavailable']);
}
