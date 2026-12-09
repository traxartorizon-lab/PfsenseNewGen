<?php
/* The HTML shell is public structure; all data comes through native auth. */
declare(strict_types=1);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
require_once('/usr/local/pkg/artex_noc.inc');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET' || ($_SERVER['QUERY_STRING'] ?? '') !== '' || !empty($_POST)) {
    artex_noc_json(400, ['ok' => false, 'error' => 'invalid_request']);
}
/* Native authgui.inc is loaded by guiconfig.inc and owns the login flow. */
require_once('/usr/local/www/guiconfig.inc');
try {
    $actor = artex_noc_actor();
    if (!function_exists('csrf_get_tokens') || !function_exists('csrf_conf')) {
        artex_noc_fail(503, 'unavailable');
    }
    /* Drop native HTML rewriting (including inline scripts); keep native
     * token generation and verification. The client reads the escaped meta. */
    csrf_conf('rewrite', false);
    if ((ob_get_status()['name'] ?? '') === 'csrf_ob_handler') {
        ob_end_clean();
    } else {
        artex_noc_fail(503, 'unavailable');
    }
    $token = csrf_get_tokens();
    if (!is_string($token) || $token === '') {
        artex_noc_fail(503, 'unavailable');
    }
    $html = @file_get_contents('/usr/local/www/artex-noc/connected.html', false, null, 0, 1048577);
    if ($html === false || strlen($html) > 1048576) {
        artex_noc_fail(503, 'unavailable');
    }
    $escape = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $html = str_replace(['%%CSRF_TOKEN%%', '%%CAN_WRITE%%', '%%OPERATOR%%'],
        [$escape($token), $actor['canWrite'] ? 'true' : 'false', $escape($actor['name'])], $html);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; object-src 'none'");
    echo $html;
} catch (ArtexNocError $e) {
    artex_noc_json($e->status, ['ok' => false, 'error' => $e->errorCode]);
} catch (Throwable $e) {
    error_log('ARTEX NOC: ' . get_class($e) . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
    artex_noc_json(503, ['ok' => false, 'error' => 'unavailable']);
}
