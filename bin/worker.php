<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Deploy\Deployer;
use App\Scanner\AutoScan;
use App\Scanner\FanOut;
use App\Scanner\NodeInfo;
use App\Scanner\Nodes;
use App\Scanner\PingHistory;
use App\Scanner\ScanAlerts;
use App\Scanner\Scanner;
use App\Support\DaemonHeartbeat;
use App\Support\Database;
use App\Support\IpUtils;
use App\Support\Migrator;
use App\Support\Reservations;
use App\Support\Settings;
use App\Support\Setup;
use App\Support\SystemSettings;
use App\Support\Tenant;

$poll = max(2, (int) env('WORKER_POLL_SECONDS', 5));
$stuckTimeoutMin = max(1, (int) env('STUCK_SCAN_TIMEOUT_MIN', 30));
$canFork = function_exists('pcntl_fork') && function_exists('pcntl_waitpid');
$once = in_array('--once', array_slice($argv, 1), true);

$children = [];
$lastPrune = null;

echo "================================================\n";
echo "  ROXIPAM scan worker started\n";
echo "  poll={$poll}s  stuck_timeout={$stuckTimeoutMin}m  fork=" . ($canFork ? 'yes' : 'no') . "\n";
echo "================================================\n";

Setup::cli('worker');
Tenant::clear();

$interrupted = Tenant::system(static fn () => Database::all("SELECT id, tenant_id FROM scan_jobs WHERE status = 'running' AND multi_node = 0"));
Tenant::system(static fn () => Database::run(
    "UPDATE scan_jobs SET status = 'failed', error_message = 'Scan interrupted (worker restarted)', completed_at = UTC_TIMESTAMP() WHERE status = 'running' AND multi_node = 0"
));
foreach ($interrupted as $job) {
    Tenant::run((int) $job['tenant_id'], static fn () => ScanAlerts::finished((int) $job['id']));
}
FanOut::failLocalRunning('Local scan interrupted (worker restarted)');
Tenant::system(static fn () => Database::run("UPDATE scan_jobs SET status = 'running' WHERE status = 'reconciling' AND multi_node = 1"));
$localCapabilities = json_encode(NodeInfo::capabilities(), JSON_UNESCAPED_SLASHES);

$running = true;
if (function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $stop = function () use (&$running) {
        echo "\n[Worker] Shutdown signal received, finishing...\n";
        $running = false;
    };
    pcntl_signal(SIGTERM, $stop);
    pcntl_signal(SIGINT, $stop);
}

while ($running) {
    if (Setup::codeChanged()) {
        echo '[Worker] Deployed code is at schema v' . Migrator::diskVersion() . ' (this process runs v' . Migrator::VERSION . "); finishing running scans, then exiting for a restart\n";
        break;
    }
    try {
        DaemonHeartbeat::beat(DaemonHeartbeat::WORKER, ['pid' => getmypid(), 'poll' => $poll]);
        reapChildren($children, $canFork);
        heartbeatLocalNode($localCapabilities);
        recoverStuckScans($stuckTimeoutMin, $children);
        FanOut::timeoutStale($stuckTimeoutMin);
        FanOut::finalizeReady();
        Deployer::sweepStale();
        $now = time();
        if ($lastPrune === null || $now - $lastPrune >= PingHistory::SWEEP_EVERY) {
            prunePingHistory();
            $lastPrune = $now;
        }
        enqueueAutoScans();
        expireReservations($once);
        processQueue($children, $canFork);
        \App\Scanner\ServiceAlerts::tick();
        \App\Hypervisor\Scheduler::tick($canFork);
        \App\Notify\Dispatcher::tick($canFork);
    } catch (\Throwable $e) {
        echo '[Worker] Loop error: ' . $e->getMessage() . "\n";
    }
    if ($once) {
        while (!empty($children) && $canFork) {
            reapChildren($children, $canFork);
            usleep(200_000);
        }
        try {
            FanOut::finalizeReady();
        } catch (\Throwable $e) {
            echo '[Worker] Loop error: ' . $e->getMessage() . "\n";
        }
        break;
    }
    sleep($poll);
}

while (!empty($children) && $canFork) {
    reapChildren($children, $canFork);
    usleep(200_000);
}
exit(0);

function reapChildren(array &$children, bool $canFork): void
{
    if (!$canFork || empty($children)) {
        return;
    }
    foreach ($children as $pid => $jobId) {
        $res = pcntl_waitpid($pid, $status, WNOHANG);
        if ($res === $pid || $res === -1) {
            unset($children[$pid]);
        }
    }
}

function recoverStuckScans(int $timeoutMin, array $children): void
{
    $stuck = Tenant::system(static fn () => Database::all("SELECT * FROM scan_jobs WHERE status IN ('pending','running') AND multi_node = 0"));
    foreach ($stuck as $job) {
        $ref = $job['started_at'] ?: $job['created_at'] ?? gmdate('Y-m-d H:i:s');
        $elapsedMin = (time() - strtotime($ref . ' UTC')) / 60;

        if ($elapsedMin > $timeoutMin && !in_array((int) $job['id'], $children, true)) {
            echo "[Worker] Recovering stuck scan #{$job['id']} ({$job['target']}), stuck ~" . round($elapsedMin) . "m\n";
            Tenant::run((int) $job['tenant_id'], static fn () => Database::run(
                "UPDATE scan_jobs SET status = 'failed', completed_at = UTC_TIMESTAMP(), progress = 100, error_message = ? WHERE id = ? AND tenant_id = @tenant",
                ['Scan timed out after ' . round($elapsedMin) . ' minutes (auto-recovered)', $job['id']]
            ));
            Tenant::run((int) $job['tenant_id'], static fn () => ScanAlerts::finished((int) $job['id']));
        }
    }
}

function heartbeatLocalNode(string $capabilities): void
{
    $network = json_encode(NodeInfo::network(), JSON_UNESCAPED_SLASHES);
    Tenant::system(static fn () => Database::run(
        'UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP(), version = ?, capabilities = ?, network = ?, network_at = UTC_TIMESTAMP() WHERE is_local = 1',
        [NodeInfo::VERSION, $capabilities, $network]
    ));
}

function prunePingHistory(): void
{
    foreach (Tenant::activeIds() as $tenantId) {
        try {
            $deleted = Tenant::run($tenantId, static function (): int {
                $cfg = PingHistory::current();
                if (!$cfg['enabled']) {
                    return 0;
                }
                return PingHistory::prune($cfg['keep_days'], $cfg['max_rows'])['deleted'];
            });
            if ($deleted > 0) {
                echo "[Worker] Pruned {$deleted} ping history row(s) of tenant #{$tenantId}\n";
            }
        } catch (\Throwable $e) {
            echo "[Worker] Ping history prune of tenant #{$tenantId} failed: {$e->getMessage()}\n";
        }
    }
}

function enqueueAutoScans(): void
{
    foreach (Tenant::activeIds() as $tenantId) {
        try {
            Tenant::run($tenantId, static fn () => enqueueTenantAutoScans());
        } catch (\Throwable $e) {
            echo "[Worker] Auto-scan of tenant #{$tenantId} failed: {$e->getMessage()}\n";
        }
    }
}

/** Reservation reminders and expiry of every active tenant, at most once a minute. */
function expireReservations(bool $now): void
{
    static $last = 0;
    if (!$now && time() - $last < 60) {
        return;
    }
    $last = time();
    foreach (Tenant::activeIds() as $tenantId) {
        try {
            Tenant::run($tenantId, static fn () => Reservations::tick());
        } catch (\Throwable $e) {
            echo "[Worker] Reservation expiry of tenant #{$tenantId} failed: {$e->getMessage()}\n";
        }
    }
}

function enqueueTenantAutoScans(): void
{
    $settings = Settings::all();
    $now = time();

    foreach (Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant') as $subnet) {
        $schedule = AutoScan::schedule($subnet, $settings);
        if (!AutoScan::due($subnet, $schedule, $now)) {
            continue;
        }
        $exists = Database::get("SELECT id FROM scan_jobs WHERE tenant_id = @tenant AND target = ? AND status IN ('pending','running','reconciling')", [$subnet['cidr']]);
        if ($exists) {
            continue;
        }
        $tooLarge = IpUtils::sizeProblem((string) $subnet['cidr']);
        if ($tooLarge !== null) {
            static $warnedSize = [];
            if (!isset($warnedSize[$subnet['tenant_id'] . ':' . $subnet['id']])) {
                $warnedSize[$subnet['tenant_id'] . ':' . $subnet['id']] = true;
                echo "[Worker] Auto-scan of {$subnet['cidr']} skipped: {$tooLarge}\n";
            }
            continue;
        }
        $scanType = $schedule['type'];
        $plan = AutoScan::plan($subnet);
        foreach ($plan['skipped'] as $why) {
            echo "[Worker] Auto-scan of {$subnet['cidr']}: skipping {$why}\n";
        }
        if ($plan['nodes'] !== null) {
            try {
                $job = FanOut::createJob($subnet['cidr'], $scanType, null, $plan['nodes'], null);
                echo "[Worker] Auto-scan enqueued for {$subnet['cidr']} ({$subnet['name']}) as multi-node scan #{$job['id']} on " . count($plan['nodes']) . " nodes\n";
                continue;
            } catch (\Throwable $e) {
                echo "[Worker] Auto-scan of {$subnet['cidr']} could not fan out ({$e->getMessage()}); scanning locally\n";
            }
        }
        if (FanOut::localNodeId() === null) {
            static $warned = [];
            if (!isset($warned[$subnet['tenant_id'] . ':' . $subnet['id']])) {
                $warned[$subnet['tenant_id'] . ':' . $subnet['id']] = true;
                echo "[Worker] Auto-scan of {$subnet['cidr']} skipped: " . Nodes::NO_SCANNER . "\n";
            }
            continue;
        }
        echo "[Worker] Auto-scan enqueued for {$subnet['cidr']} ({$subnet['name']})\n";
        Database::run(
            'INSERT INTO scan_jobs (tenant_id, target, scan_type, created_by) VALUES (@tenant, ?, ?, NULL)',
            [$subnet['cidr'], $scanType]
        );
    }
}

function processQueue(array &$children, bool $canFork): void
{
    $maxConcurrent = max(1, (int) (SystemSettings::get('max_concurrent_scans') ?? 3));

    if ($canFork) {
        while (count($children) < $maxConcurrent) {
            $assignment = FanOut::claimLocal();
            if ($assignment) {
                Database::disconnect();
                $pid = pcntl_fork();
                if ($pid === -1) {
                    echo "[Worker] fork() failed; running assignment #{$assignment['id']} inline\n";
                    runLocalAssignment($assignment);
                } elseif ($pid === 0) {
                    runLocalAssignment($assignment);
                    exit(0);
                } else {
                    $children[$pid] = (int) $assignment['job_id'];
                    echo "[Worker] Started local assignment #{$assignment['id']} of multi-node scan #{$assignment['job_id']} in child pid {$pid}\n";
                }
                continue;
            }
            $job = claimNextPending();
            if (!$job) {
                break;
            }
            Database::disconnect();
            $pid = pcntl_fork();
            if ($pid === -1) {
                echo "[Worker] fork() failed; running scan #{$job['id']} inline\n";
                runScanSafely($job);
            } elseif ($pid === 0) {
                try {
                    Tenant::run((int) $job['tenant_id'], static fn () => Scanner::runScan((int) $job['id']));
                } catch (\Throwable $e) {
                    echo "[Worker] child scan #{$job['id']} failed: {$e->getMessage()}\n";
                }
                exit(0);
            } else {
                $children[$pid] = (int) $job['id'];
                echo "[Worker] Started scan #{$job['id']} ({$job['target']}) in child pid {$pid}\n";
            }
        }
    } else {

        $running = (int) Tenant::system(static fn () => Database::scalar("SELECT COUNT(*) FROM scan_jobs WHERE status = 'running' AND multi_node = 0", [], 0));
        if ($running >= $maxConcurrent) {
            return;
        }
        $assignment = FanOut::claimLocal();
        if ($assignment) {
            echo "[Worker] Running local assignment #{$assignment['id']} of multi-node scan #{$assignment['job_id']} synchronously\n";
            runLocalAssignment($assignment);
            return;
        }
        $job = claimNextPending();
        if ($job) {
            echo "[Worker] Running scan #{$job['id']} ({$job['target']}) synchronously\n";
            runScanSafely($job);
        }
    }
}

/**
 * The oldest pending classic scan of any tenant, claimed (first in, first out across tenants);
 * includes tenant_id. Classic scans run on the local node, so a job whose tenant neither owns
 * the local node nor has it shared fails instead of running.
 */
function claimNextPending(): ?array
{
    for ($tries = 0; $tries < 20; $tries++) {
        $job = Tenant::system(static fn () => Database::get("SELECT * FROM scan_jobs WHERE status = 'pending' AND multi_node = 0 ORDER BY id ASC LIMIT 1"));
        if (!$job) {
            return null;
        }
        if (Tenant::run((int) $job['tenant_id'], static fn (): bool => FanOut::localNodeId() === null)) {
            echo "[Worker] Scan #{$job['id']} failed: " . Nodes::NO_SCANNER . "\n";
            Tenant::run((int) $job['tenant_id'], static fn () => Database::run(
                "UPDATE scan_jobs SET status = 'failed', completed_at = UTC_TIMESTAMP(), progress = 100, error_message = ?, progress_text = ? WHERE id = ? AND tenant_id = @tenant AND status = 'pending'",
                [Nodes::NO_SCANNER, 'Scan failed: ' . Nodes::NO_SCANNER, $job['id']]
            ));
            Tenant::run((int) $job['tenant_id'], static fn () => ScanAlerts::finished((int) $job['id']));
            continue;
        }
        $claimed = Tenant::system(static fn () => Database::run(
            "UPDATE scan_jobs SET status = 'running', started_at = UTC_TIMESTAMP() WHERE id = ? AND status = 'pending'",
            [$job['id']]
        ));
        return $claimed->changes === 1 ? $job : null;
    }
    return null;
}

function runLocalAssignment(array $assignment): void
{
    Tenant::run((int) $assignment['tenant_id'], static fn () => FanOut::runLocalAssignment((int) $assignment['id']));
}

function runScanSafely(array $job): void
{
    $jobId = (int) $job['id'];
    Tenant::run((int) $job['tenant_id'], static function () use ($jobId): void {
        try {
            Scanner::runScan($jobId);
        } catch (\Throwable $e) {
            echo "[Worker] scan #{$jobId} failed: {$e->getMessage()}\n";
            Database::run(
                "UPDATE scan_jobs SET status = 'failed', completed_at = UTC_TIMESTAMP(), error_message = ? WHERE id = ? AND tenant_id = @tenant",
                [$e->getMessage(), $jobId]
            );
            ScanAlerts::finished($jobId);
        }
    });
}
