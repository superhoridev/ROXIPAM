<?php

declare(strict_types=1);

/*
 * Runs one scanner node deploy (a scanner_deploys row). Started detached by the web app;
 * credentials arrive as JSON on fd 3 (or on stdin with --stdin) and are never stored:
 * {"secrets": {...}, "require_host_key": "SHA256:..."|null}. require_host_key is set when saved
 * credentials are reused; the deploy then refuses any other host key, even one never pinned.
 */

require dirname(__DIR__) . '/bootstrap.php';

use App\Deploy\Deployer;
use App\Support\Database;
use App\Support\Tenant;

$id = (int) ($argv[1] ?? 0);
if ($id <= 0) {
    fwrite(STDERR, "usage: php bin/deploy.php <deploy-id> [--stdin]\n");
    exit(2);
}
$raw = '';
$fh = in_array('--stdin', $argv, true) ? STDIN : @fopen('php://fd/3', 'r');
if ($fh) {
    $raw = (string) stream_get_contents($fh);
    if ($fh !== STDIN) {
        fclose($fh);
    }
}
$input = json_decode($raw, true);
unset($raw);
$input = is_array($input) ? $input : [];
$tenant = Tenant::system(static fn () => Database::scalar('SELECT tenant_id FROM scanner_deploys WHERE id = ?', [$id]));
if ($tenant !== null) {
    Tenant::set((int) $tenant);
}
$requireHostKey = isset($input['require_host_key']) && is_string($input['require_host_key']) ? $input['require_host_key'] : null;
$ok = (new Deployer($id, is_array($input['secrets'] ?? null) ? $input['secrets'] : [], $requireHostKey))->run();
exit($ok ? 0 : 1);
