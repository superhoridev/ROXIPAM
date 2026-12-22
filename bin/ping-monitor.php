<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Scanner\PingMonitor;
use App\Support\DaemonHeartbeat;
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
$monitor = new PingMonitor(PingMonitor::icmp($ping));

while ($running) {
    if (Setup::codeChanged()) {
        echo '[PingMonitor] Deployed code is at schema v' . Migrator::diskVersion() . ' (this process runs v' . Migrator::VERSION . "); exiting for a restart\n";
        break;
    }
    $sleep = (float) PingMonitor::MAX_SLEEP;
    $pinged = 0;
    try {
        $tick = $monitor->tick();
        $sleep = $tick['sleep'];
        $pinged = count($tick['pinged']);
    } catch (\Throwable $e) {
        echo '[PingMonitor] Error: ' . $e->getMessage() . "\n";
    }
    try {
        DaemonHeartbeat::beat(DaemonHeartbeat::PING_MONITOR, ['pid' => getmypid(), 'pinged' => $pinged]);
    } catch (\Throwable $e) {
        echo '[PingMonitor] Heartbeat error: ' . $e->getMessage() . "\n";
    }

    if ($once) {
        break;
    }
    $until = microtime(true) + $sleep;
    while ($running && ($left = $until - microtime(true)) > 0) {
        usleep((int) (min(1.0, $left) * 1_000_000));
    }
}

echo "[PingMonitor] Stopped.\n";
exit(0);
