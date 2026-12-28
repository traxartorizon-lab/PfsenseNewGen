<?php
/* Retired settings endpoint: overwrite legacy code during signed migration. */
declare(strict_types=1);
require_once('/usr/local/www/guiconfig.inc');
http_response_code(410);
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
echo 'A integração de IA foi removida. Use Services > pfSenseNewGen NOC.';
