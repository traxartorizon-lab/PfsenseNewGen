<?php
/* Operator-only installation in the owned, isolated CE laboratory. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    exit(77);
}
$root = dirname(__DIR__);
$files = [
    __DIR__ . '/artex_config.php' => '/usr/local/pkg/artex_config.php',
    __DIR__ . '/artex_pf.php' => '/usr/local/pkg/artex_pf.php',
    __DIR__ . '/artex_noc.inc' => '/usr/local/pkg/artex_noc.inc',
    __DIR__ . '/artex_noc.priv.inc' => '/usr/local/pkg/priv/artex_noc.priv.inc',
    __DIR__ . '/artex_noc.php' => '/usr/local/www/artex_noc.php',
    __DIR__ . '/artex_noc_api.php' => '/usr/local/www/artex_noc_api.php',
    $root . '/dashboard/connected.html' => '/usr/local/www/artex-noc/connected.html',
    $root . '/dashboard/connected.js' => '/usr/local/www/artex-noc/connected.js',
    $root . '/dashboard/connected.css' => '/usr/local/www/artex-noc/connected.css',
    $root . '/dashboard/dashboard.css' => '/usr/local/www/artex-noc/dashboard.css',
];
function trustedDirectory(string $path): void {
    $current = '';
    foreach (explode('/', ltrim($path, '/')) as $part) {
        $current .= '/' . $part;
        if (!file_exists($current) && !is_link($current)) {
            if (!mkdir($current, 0755)) {
                throw new RuntimeException('directory_creation_failed');
            }
        }
        $s = lstat($current);
        if ($s === false || $s['uid'] !== 0 || ($s['mode'] & 0170000) !== 0040000 || ($s['mode'] & 0022) !== 0) {
            throw new RuntimeException('unsafe_install_directory');
        }
    }
}
function atomicInstall(string $target, string $data, int $mode): void {
    $temporary = $target . '.tmp-' . bin2hex(random_bytes(16));
    $handle = fopen($temporary, 'xb');
    $renamed = false;
    try {
        if ($handle === false || !chmod($temporary, $mode) || fwrite($handle, $data) !== strlen($data) || !fflush($handle) || !fsync($handle)) {
            throw new RuntimeException('install_write_failed');
        }
        fclose($handle); $handle = false;
        if (!rename($temporary, $target)) { throw new RuntimeException('install_rename_failed'); }
        $renamed = true;
    } finally {
        if (is_resource($handle)) { fclose($handle); }
        if (!$renamed && is_file($temporary)) { unlink($temporary); }
    }
}
function privateFile(string $path): void {
    $s = lstat($path);
    if ($s === false || $s['uid'] !== 0 || ($s['mode'] & 0170000) !== 0100000 || ($s['mode'] & 07777) !== 0600 || $s['nlink'] !== 1) {
        throw new RuntimeException('unsafe_install_registry');
    }
}
$registryDir = '/usr/local/share/pfsense-ligth-lab';
trustedDirectory($registryDir);
$lockPath = $registryDir . '/.gateway.lock';
if (file_exists($lockPath) || is_link($lockPath)) { privateFile($lockPath); }
umask(0077);
$lock = fopen($lockPath, 'c');
if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) { throw new RuntimeException('install_in_progress'); }
privateFile($lockPath);
$registry = $registryDir . '/gateway-files.json';
$previous = [];
if (file_exists($registry) || is_link($registry)) {
    privateFile($registry);
    $bytes = file_get_contents($registry, false, null, 0, 65537);
    if ($bytes === false || strlen($bytes) > 65536) { throw new RuntimeException('invalid_registry'); }
    $previous = json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($previous)) { throw new RuntimeException('invalid_registry'); }
}
$installed = [];
foreach ($files as $source => $target) {
    trustedDirectory(dirname($target));
    $data = file_get_contents($source);
    if ($data === false || strlen($data) > 1048576) {
        throw new RuntimeException('invalid_source');
    }
    if (file_exists($target) || is_link($target)) {
        $s = lstat($target);
        if ($s === false || $s['uid'] !== 0 || ($s['mode'] & 0170000) !== 0100000 || ($s['mode'] & 0022) !== 0 || $s['nlink'] !== 1) {
            throw new RuntimeException('unsafe_install_target');
        }
        $actual = hash_file('sha256', $target);
        if (!hash_equals(hash('sha256', $data), $actual)) {
            if (!is_string($previous[$target] ?? null) || !preg_match('/^[a-f0-9]{64}$/', $previous[$target]) || !hash_equals($previous[$target], $actual)) {
                throw new RuntimeException('existing_file_differs_review_required');
            }
            atomicInstall($target, $data, 0644);
        }
        $installed[$target] = hash('sha256', $data);
        continue;
    }
    atomicInstall($target, $data, 0644);
    $installed[$target] = hash('sha256', $data);
}
atomicInstall($registry, json_encode($installed, JSON_THROW_ON_ERROR), 0600);
echo json_encode(['ok' => true, 'installedFiles' => count($files), 'mode' => 'synthetic_lab', 'defaultPrivilegesChanged' => false], JSON_THROW_ON_ERROR) . "\n";
