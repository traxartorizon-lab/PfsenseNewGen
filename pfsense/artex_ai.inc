<?php
/* Reserved signed-update path. Only retires the former owned configuration. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || posix_getuid() !== 0 || posix_geteuid() !== 0 ||
    __FILE__ !== '/usr/local/pkg/artex_ai.inc' || ($argv ?? []) !== [__FILE__, '--retire-owned-configuration']) {
    exit(64);
}
$path = '/usr/local/etc/artex/openai.json';
$current = '';
foreach (explode('/', ltrim($path, '/')) as $part) {
    $current .= '/' . $part;
    if (!file_exists($current) && !is_link($current)) { echo "legacy_ai_configuration_absent\n"; exit(0); }
    $s = lstat($current);
    $last = $current === $path;
    if ($s === false || $s['uid'] !== 0 || ($s['mode'] & 0022) !== 0 ||
        ($s['mode'] & 0170000) !== ($last ? 0100000 : 0040000) ||
        ($last && (($s['mode'] & 07777) !== 0600 || $s['nlink'] !== 1))) {
        fwrite(STDERR, "legacy_ai_configuration_requires_manual_review\n"); exit(1);
    }
}
if (!unlink($path)) { exit(1); }
echo "legacy_ai_configuration_removed\n";
