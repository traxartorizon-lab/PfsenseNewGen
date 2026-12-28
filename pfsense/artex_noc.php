<?php
/* The HTML shell is public structure; all data comes through native auth. */
declare(strict_types=1);
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
require_once('/usr/local/pkg/artex_noc.inc');
/* Authenticate before filtering the page request: native login posts here. */
require_once('/usr/local/www/guiconfig.inc');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET' || ($_SERVER['QUERY_STRING'] ?? '') !== '' || !empty($_POST)) {
    artex_noc_json(400, ['ok' => false, 'error' => 'invalid_request']);
}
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
    $html = str_replace(['%%CSRF_TOKEN%%', '%%CAN_WRITE%%', '%%OPERATOR%%'], [$escape($token), $actor['canWrite'] ? 'true' : 'false', $escape($actor['name'])], $html);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    $nonce = base64_encode(random_bytes(24));
    header("Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-$nonce'; style-src 'self' 'nonce-$nonce'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; object-src 'none'");
    $pgtitle = [gettext('Services'), gettext('pfSenseNewGen'), gettext('NOC')];
    ob_start();
    include('/usr/local/www/head.inc');
    $tabs = [[gettext('NOC'), true, '/artex_noc.php']];
    display_top_tabs($tabs);
    $cssVersion = substr(hash_file('sha256', '/usr/local/www/artex-noc/connected.css'), 0, 16);
    $jsVersion = substr(hash_file('sha256', '/usr/local/www/artex-noc/connected.js'), 0, 16);
    echo '<link rel="stylesheet" href="/artex-noc/connected.css?v='.$cssVersion.'">', $html,
        '<script type="module" src="/artex-noc/connected.js?v='.$jsVersion.'"></script>';
    include('/usr/local/www/foot.inc');
    $page = ob_get_clean();
    // Match whole trusted blocks so tag-like text inside native JS is intact.
    // No inline event handlers, eval or external scripts are authorized.
    echo preg_replace_callback('/<(script|style)\b([^>]*)>(.*?)<\/\1\s*>/is',
        static fn(array $m): string => '<'.$m[1].' nonce="'.$nonce.'"'.$m[2].'>'.$m[3].'</'.$m[1].'>', $page);
} catch (ArtexNocError $e) {
    artex_noc_json($e->status, ['ok' => false, 'error' => $e->errorCode]);
} catch (Throwable $e) {
    error_log('pfSenseNewGen NOC: ' . get_class($e) . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
    artex_noc_json(503, ['ok' => false, 'error' => 'unavailable']);
}
