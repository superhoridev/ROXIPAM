<?php

declare(strict_types=1);

/*
 * Stands in for the demo's scanner nodes and the worker while screenshots are taken: keeps every
 * node's heartbeat fresh (so they show as online), picks up scans started in the UI on any demo
 * node (including `local`), reports progress slowly enough to film, posts made-up results from
 * demo/world.php and finalizes multi-node jobs. Nothing is really scanned.
 *
 *   php scripts/docs/fake-agents.php [--seconds-per-scan=8]
 *
 * Uses the same FanOut calls as AgentController (claim, progress, results) and bin/worker.php
 * (finalizeReady), in-process. Run it only against the demo database.
 */

$root = dirname(__DIR__, 2);
if (!str_contains((string) getenv('DB_DATABASE'), 'demo') && getenv('DEMO_FORCE') !== '1') {
    fwrite(STDERR, "fake-agents: DB_DATABASE must be the demo database\n");
    exit(2);
}
require $root . '/bootstrap.php';
require __DIR__ . '/demo/lib.php';

use App\Scanner\FanOut;
use App\Scanner\Scanner;
use App\Support\Database;
use App\Support\Tenant;

$secondsPerScan = 8.0;
foreach (array_slice($argv, 1) as $arg) {
    if (preg_match('/^--seconds-per-scan=(\d+(?:\.\d+)?)$/', $arg, $m)) {
        $secondsPerScan = (float) $m[1];
    }
}
$world = DemoWorld::load();
$running = true;
if (function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    pcntl_signal(SIGTERM, static function () use (&$running): void { $running = false; });
    pcntl_signal(SIGINT, static function () use (&$running): void { $running = false; });
}

/** @var array<int, array{node: array, a: array, ips: list<string>, slug: string, started: float, phase: int}> */
$active = [];
$lastBeat = 0.0;
echo "[fake-agents] running, {$secondsPerScan}s per scan\n";

while ($running) {
    $now = microtime(true);
    if ($now - $lastBeat > 5) {
        Tenant::system(static fn () => Database::run('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() WHERE deleted_at IS NULL AND enabled = 1 AND (token_hash IS NOT NULL OR is_local = 1)'));
        $lastBeat = $now;
    }

    $nodes = Tenant::system(static fn () => Database::all('SELECT * FROM scanner_nodes WHERE deleted_at IS NULL AND enabled = 1'));
    foreach ($nodes as $node) {
        foreach (DemoWorld::pendingFor((int) $node['id']) as $a) {
            if (isset($active[(int) $a['id']])) {
                continue;
            }
            $tenantId = (int) $a['tenant_id'];
            $slug = (string) Tenant::system(static fn () => Database::scalar('SELECT slug FROM tenants WHERE id = ?', [$tenantId]));
            $claimed = Tenant::run($tenantId, static function () use ($a): ?array {
                $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$a['job_id']]);
                if ($a['status'] === 'pending') {
                    $ok = Database::run(
                        "UPDATE scan_assignments SET status = 'running', started_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(), progress_text = 'Claimed' WHERE id = ? AND tenant_id = @tenant AND status = 'pending'",
                        [$a['id']]
                    );
                    if ($ok->changes !== 1) {
                        return null;
                    }
                }
                FanOut::refreshJob((int) $a['job_id']);
                return ['job' => $job, 'a' => Database::get('SELECT * FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$a['id']]), 'ips' => Scanner::resolveTarget($job['target'])['ips']];
            });
            if ($claimed === null) {
                continue;
            }
            $active[(int) $a['id']] = ['node' => $node, 'a' => $claimed['a'], 'ips' => $claimed['ips'], 'slug' => $slug,
                'started' => microtime(true) + 0.6 * count($active), 'phase' => 3, 'tenant' => $tenantId];
            echo "[fake-agents] {$node['name']} claimed assignment #{$a['id']} ({$claimed['job']['target']})\n";
        }
    }

    foreach ($active as $id => $run) {
        $elapsed = microtime(true) - $run['started'];
        $total = count($run['ips']);
        $speed = 1.0 + 0.25 * (abs(crc32($run['node']['name'])) % 3);
        $frac = max(0.0, min(1.0, $elapsed / ($secondsPerScan * $speed)));
        Tenant::run($run['tenant'], static function () use ($world, $run, $frac, $total, $id, &$active): void {
            if ($frac >= 1.0) {
                DemoWorld::playAssignment($world, $run['slug'], $run['node'], $run['a'], $run['ips'], $run['phase']);
                echo "[fake-agents] {$run['node']['name']} finished assignment #{$id}\n";
                unset($active[$id]);
                return;
            }
            $done = (int) floor($total * $frac);
            FanOut::recordProgress($run['a'], $done, $total, "Scanning {$done}/{$total} addresses");
        });
    }

    FanOut::finalizeReady();
    usleep(400_000);
}
echo "[fake-agents] stopped\n";
