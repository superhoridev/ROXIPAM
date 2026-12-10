<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Audit;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Setup;
use App\Support\Tenant;

$ping = (string) env('PING_PATH', '/bin/ping');
echo "[PingMonitor] Started (binary: {$ping})\n";

Setup::cli('ping-monitor');

$running = true;
if (function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $stop = function () use (&$running) {
        $running = false;
    };
    pcntl_signal(SIGTERM, $stop);
    pcntl_signal(SIGINT, $stop);
}

$once = in_array('--once', array_slice($argv, 1), true);
Tenant::clear();

while ($running) {
    if (Setup::codeChanged()) {
        echo '[PingMonitor] Deployed code is at schema v' . Migrator::diskVersion() . ' (this process runs v' . Migrator::VERSION . "); exiting for a restart\n";
        break;
    }
    try {
        $targets = Tenant::system(static fn () => Database::all(
            "SELECT pt.*, ia.ip, ia.hostname, ia.status
             FROM ping_targets pt
             JOIN ip_addresses ia ON ia.id = pt.ip_id AND ia.tenant_id = pt.tenant_id
             JOIN tenants t ON t.id = pt.tenant_id AND t.status = 'active'
             JOIN tenant_settings ts ON ts.tenant_id = pt.tenant_id AND ts.`key` = 'ping_monitor_enabled' AND ts.value = 'true'
             WHERE pt.enabled = 1
             ORDER BY pt.tenant_id, pt.id"
        ));

        foreach ($targets as $t) {
            [$reachable, $latency] = pingOnce($ping, $t['ip']);
            try {
                Tenant::run((int) $t['tenant_id'], static fn () => recordPing($t, $reachable, $latency));
            } catch (\Throwable $e) {
                echo "[PingMonitor] Error recording {$t['ip']} (tenant #{$t['tenant_id']}): {$e->getMessage()}\n";
            }
        }

        Tenant::system(static fn () => Database::run("DELETE FROM ping_history WHERE checked_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)"));
    } catch (\Throwable $e) {
        echo '[PingMonitor] Error: ' . $e->getMessage() . "\n";
    }

    if ($once) {
        break;
    }
    sleep(30);
}

echo "[PingMonitor] Stopped.\n";
exit(0);

function recordPing(array $t, bool $reachable, ?int $latency): void
{
    if ($reachable) {
        Database::run('INSERT INTO ping_history (tenant_id, ip_id, latency, reachable) VALUES (@tenant, ?, ?, 1)', [$t['ip_id'], $latency]);
        $prev = Database::get('SELECT reachable FROM ping_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY checked_at DESC LIMIT 1 OFFSET 1', [$t['ip_id']]);
        if ($prev && (int) $prev['reachable'] === 0) {
            Audit::notify('ping_recovered', "{$t['ip']} back online", "Latency: {$latency}ms", 'success', "/ip/detail?id={$t['ip_id']}", "ping:{$t['ip']}", $t['ip'], 'up');
        }
    } else {
        Database::run('INSERT INTO ping_history (tenant_id, ip_id, latency, reachable) VALUES (@tenant, ?, NULL, 0)', [$t['ip_id']]);
        $prev = Database::get('SELECT reachable FROM ping_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY checked_at DESC LIMIT 1 OFFSET 1', [$t['ip_id']]);
        if (!$prev || (int) $prev['reachable'] === 1) {
            $label = $t['hostname'] ?: $t['ip'];
            Audit::notify('ping_failed', "{$t['ip']} unreachable", "{$label} failed ping", 'danger', "/ip/detail?id={$t['ip_id']}", "ping:{$t['ip']}", $t['ip'], 'down');
        }
    }
}

function pingOnce(string $ping, string $ip): array
{
    $cmd = [$ping, '-c', '1', '-W', '2', $ip];
    $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open($cmd, $descriptors, $pipes);
    if (!is_resource($proc)) {
        return [false, null];
    }
    $out = stream_get_contents($pipes[1]);
    foreach ($pipes as $p) {
        if (is_resource($p)) {
            fclose($p);
        }
    }
    $code = proc_close($proc);
    if ($code === 0 && preg_match('/time[=<](\d+\.?\d*)/', (string) $out, $m)) {
        return [true, (int) round((float) $m[1])];
    }
    return [false, null];
}
