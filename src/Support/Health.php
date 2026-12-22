<?php

declare(strict_types=1);

namespace App\Support;

use App\Controllers\ScannerController;
use App\Scanner\NodeInfo;
use App\Scanner\Nodes;
use App\Scanner\PingHistory;

/**
 * Read-only system status for the Health page: the daemons' last runs, queues, scanner nodes,
 * deploy queue, disk and database size, versions and uptime, with warnings for anything stale.
 * Everything tenant-specific is read for the current tenant; never includes tokens, credentials,
 * hosts, addresses or file paths.
 */
final class Health
{
    public const SETTING_WORKER_STALE = 'health_worker_stale_seconds';
    public const SETTING_PING_STALE = 'health_ping_stale_seconds';
    public const DEFAULT_STALE = 60;
    public const MIN_STALE = 10;
    public const MAX_STALE = 3600;
    public const STUCK_QUEUE_SECONDS = 600;
    public const STUCK_DEPLOY_SECONDS = 1800;
    public const LOW_DISK_PERCENT = 10;
    public const LOW_DISK_BYTES = 500 * 1024 * 1024;

    /** A submitted stale-threshold value in whole seconds within the bounds, or null. */
    public static function staleSeconds(mixed $value): ?int
    {
        if (is_bool($value) || (!is_int($value) && !is_string($value))) {
            return null;
        }
        $n = filter_var($value, FILTER_VALIDATE_INT);
        return $n !== false && $n >= self::MIN_STALE && $n <= self::MAX_STALE ? $n : null;
    }

    public static function effectiveStale(?string $stored): int
    {
        return $stored === null ? self::DEFAULT_STALE : (self::staleSeconds($stored) ?? self::DEFAULT_STALE);
    }

    public static function collect(): array
    {
        $now = time();
        $settings = Settings::all();
        $workerStale = self::effectiveStale(isset($settings[self::SETTING_WORKER_STALE]) ? (string) $settings[self::SETTING_WORKER_STALE] : null);
        $pingStale = self::effectiveStale(isset($settings[self::SETTING_PING_STALE]) ? (string) $settings[self::SETTING_PING_STALE] : null);
        $beats = DaemonHeartbeat::all();
        $worker = self::daemon($beats[DaemonHeartbeat::WORKER] ?? null, $workerStale, $now);
        $ping = self::daemon($beats[DaemonHeartbeat::PING_MONITOR] ?? null, $pingStale, $now);

        $started = microtime(true);
        Database::scalar('SELECT 1');
        $latency = round((microtime(true) - $started) * 1000, 2);
        $dbSize = (int) Database::scalar(
            'SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = ?',
            [(string) env('DB_DATABASE', 'roxy_ipam')],
            0
        );
        $uptime = (int) (Database::get("SHOW GLOBAL STATUS LIKE 'Uptime'")['Value'] ?? 0);
        $schemaDb = Migrator::storedVersion();
        $storageBytes = self::dirBytes(base_path('storage'));
        $logsBytes = self::dirBytes(base_path('storage/logs'));
        $freeBytes = @disk_free_space(base_path());
        $totalBytes = @disk_total_space(base_path());
        $freeBytes = $freeBytes === false ? null : (int) $freeBytes;
        $totalBytes = $totalBytes === false ? null : (int) $totalBytes;

        $scan = self::queue((array) Database::get(
            "SELECT COALESCE(SUM(status = 'pending'), 0) AS pending,
                    COALESCE(SUM(status = 'running'), 0) AS running,
                    COALESCE(SUM(status = 'failed' AND completed_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)), 0) AS failed_24h
             FROM scan_jobs WHERE tenant_id = @tenant"
        ), $now);
        $agent = self::queue((array) Database::get(
            "SELECT COALESCE(SUM(status = 'pending'), 0) AS pending,
                    COALESCE(SUM(status = 'running'), 0) AS running,
                    COALESCE(SUM(status IN ('failed', 'timeout') AND completed_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)), 0) AS failed_24h,
                    MIN(CASE WHEN status = 'pending' THEN created_at END) AS oldest_pending_at
             FROM scan_assignments WHERE tenant_id = @tenant"
        ), $now);
        $deployRow = Database::get(
            "SELECT COALESCE(SUM(status = 'pending'), 0) AS pending,
                    COALESCE(SUM(status = 'running'), 0) AS running,
                    COALESCE(SUM(status = 'failed' AND COALESCE(finished_at, updated_at) >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)), 0) AS failed_24h,
                    MIN(CASE WHEN status IN ('pending', 'running') THEN created_at END) AS oldest_active_at
             FROM scanner_deploys WHERE tenant_id = @tenant"
        ) ?? [];
        $oldestActive = $deployRow['oldest_active_at'] ?? null;
        $lastDeploy = Database::get(
            'SELECT d.status, d.created_at, d.finished_at, n.name AS node_name
             FROM scanner_deploys d
             JOIN scanner_nodes n ON n.id = d.node_id AND n.tenant_id = d.tenant_id
             WHERE d.tenant_id = @tenant
             ORDER BY d.id DESC LIMIT 1'
        );
        $deploys = [
            'pending' => (int) ($deployRow['pending'] ?? 0),
            'running' => (int) ($deployRow['running'] ?? 0),
            'failed_24h' => (int) ($deployRow['failed_24h'] ?? 0),
            'oldest_active_at' => $oldestActive,
            'oldest_active_age_seconds' => self::age($oldestActive, $now),
            'last' => $lastDeploy === null ? null : [
                'status' => (string) $lastDeploy['status'],
                'node_name' => (string) $lastDeploy['node_name'],
                'at' => $lastDeploy['finished_at'] ?? $lastDeploy['created_at'],
            ],
        ];

        $owners = Nodes::tenantNames();
        $window = ScannerController::onlineWindow();
        $nodes = [];
        foreach (Database::all(
            "SELECT n.id, n.tenant_id, n.name, n.kind, n.is_local, n.is_shared, n.enabled, n.version, n.last_heartbeat_at,
                    (SELECT COUNT(*) FROM scan_assignments a WHERE a.tenant_id = @tenant AND a.node_id = n.id AND a.status IN ('pending', 'running')) AS active_assignments
             FROM scanner_nodes n
             WHERE (n.tenant_id = @tenant OR n.is_shared = 1) AND n.deleted_at IS NULL
             ORDER BY n.is_local DESC, n.tenant_id = @tenant DESC, n.name, n.id"
        ) as $n) {
            $owned = !Nodes::isForeign($n);
            $age = self::age($n['last_heartbeat_at'], $now);
            $nodes[] = [
                'id' => (int) $n['id'],
                'name' => (string) $n['name'],
                'kind' => (string) $n['kind'],
                'is_local' => (bool) (int) $n['is_local'],
                'is_shared' => (bool) (int) $n['is_shared'],
                'owned' => $owned,
                'owner' => $owned ? null : ($owners[(int) $n['tenant_id']] ?? null),
                'enabled' => (bool) (int) $n['enabled'],
                'online' => $age !== null && $age <= $window,
                'last_seen_at' => $n['last_heartbeat_at'],
                'last_seen_age_seconds' => $age,
                'version' => $owned ? $n['version'] : null,
                'active_assignments' => (int) $n['active_assignments'],
            ];
        }

        $history = Database::get(
            'SELECT COUNT(*) AS rows_count, MIN(checked_at) AS oldest_at, MAX(checked_at) AS newest_at FROM ping_history WHERE tenant_id = @tenant'
        ) ?? [];
        $pingHistory = [
            'rows' => (int) ($history['rows_count'] ?? 0),
            'oldest_at' => $history['oldest_at'] ?? null,
            'newest_at' => $history['newest_at'] ?? null,
            'retention' => PingHistory::fromSettings($settings),
        ];

        $warnings = [];
        $warn = static function (string $code, string $message) use (&$warnings): void {
            $warnings[] = ['code' => $code, 'level' => 'warning', 'message' => $message];
        };
        if ($worker['never']) {
            $warn('worker_never', 'Worker: no heartbeat recorded yet. Check that the worker service (ipam-worker) is running.');
        } elseif ($worker['stale']) {
            $warn('worker_stale', 'Worker is stale: last run ' . self::duration($worker['age_seconds']) . ' ago (stale after ' . $workerStale . ' s). Check that the worker service (ipam-worker) is running.');
        }
        if ($ping['never']) {
            $warn('ping_monitor_never', 'Ping monitor: no heartbeat recorded yet. Check that the ping monitor service (ipam-ping-monitor) is running.');
        } elseif ($ping['stale']) {
            $warn('ping_monitor_stale', 'Ping monitor is stale: last run ' . self::duration($ping['age_seconds']) . ' ago (stale after ' . $pingStale . ' s). Check that the ping monitor service (ipam-ping-monitor) is running.');
        }
        foreach ($nodes as $n) {
            if ($n['enabled'] && !$n['online']) {
                $warn('node_offline', "Scanner node '{$n['name']}' is offline (" . ($n['last_seen_age_seconds'] === null ? 'never seen' : 'last heartbeat ' . self::duration($n['last_seen_age_seconds']) . ' ago') . ').');
            }
        }
        if ($agent['oldest_pending_age_seconds'] !== null && $agent['oldest_pending_age_seconds'] > self::STUCK_QUEUE_SECONDS) {
            $warn('agent_queue_stuck', 'Agent queue: the oldest pending task has waited ' . self::duration($agent['oldest_pending_age_seconds']) . '. Check that the scanner nodes are running.');
        }
        if ($deploys['oldest_active_age_seconds'] !== null && $deploys['oldest_active_age_seconds'] > self::STUCK_DEPLOY_SECONDS) {
            $warn('deploy_stuck', 'Scanner deploy queue: a deploy has been active for ' . self::duration($deploys['oldest_active_age_seconds']) . '.');
        }
        $freePercent = $freeBytes !== null && $totalBytes !== null && $totalBytes > 0 ? round($freeBytes / $totalBytes * 100, 1) : null;
        if ($freeBytes !== null && ($freeBytes < self::LOW_DISK_BYTES || ($freePercent !== null && $freePercent < self::LOW_DISK_PERCENT))) {
            $warn('disk_low', 'Free disk space is low: ' . self::bytes($freeBytes) . ($freePercent !== null ? " ({$freePercent}%)" : '') . ' left.');
        }
        if ($schemaDb !== Migrator::VERSION) {
            $warn('schema_mismatch', 'Database schema is version ' . $schemaDb . ', code expects ' . Migrator::VERSION . '. Run database/migrate.php.');
        }

        $pingEnabled = ($settings['ping_monitor_enabled'] ?? 'false') === 'true';
        $activeTargets = (int) Database::scalar('SELECT COUNT(*) FROM ping_targets WHERE tenant_id = @tenant AND enabled = 1', [], 0);

        return [
            'checked_at' => gmdate('Y-m-d\TH:i:s\Z', $now),
            'status' => $warnings === [] ? 'ok' : 'warning',
            'app' => [
                'version' => NodeInfo::VERSION,
                'agent_version' => NodeInfo::VERSION,
                'schema_version' => Migrator::VERSION,
                'schema_db_version' => $schemaDb,
                'php_version' => PHP_VERSION,
                'uptime_seconds' => $uptime,
                'uptime_human' => self::duration($uptime),
            ],
            'database' => [
                'connected' => true,
                'latency_ms' => $latency,
                'size_bytes' => $dbSize,
                'size_human' => self::bytes($dbSize),
            ],
            'disk' => [
                'storage_bytes' => $storageBytes,
                'storage_human' => self::bytes($storageBytes),
                'logs_bytes' => $logsBytes,
                'logs_human' => self::bytes($logsBytes),
                'db_bytes' => $dbSize,
                'db_human' => self::bytes($dbSize),
                'free_bytes' => $freeBytes,
                'free_human' => $freeBytes === null ? null : self::bytes($freeBytes),
                'total_bytes' => $totalBytes,
                'total_human' => $totalBytes === null ? null : self::bytes($totalBytes),
                'free_percent' => $freePercent,
            ],
            'worker' => $worker,
            'ping_monitor' => $ping + [
                'enabled_for_tenant' => $pingEnabled,
                'active_targets' => $activeTargets,
            ],
            'queues' => ['scan' => $scan, 'agent' => $agent, 'deploys' => $deploys],
            'nodes' => $nodes,
            'ping_history' => $pingHistory,
            'warnings' => $warnings,
        ];
    }

    /** @param array{last_run_at: string, details: ?array}|null $beat */
    private static function daemon(?array $beat, int $threshold, int $now): array
    {
        if ($beat === null) {
            return ['last_run_at' => null, 'age_seconds' => null, 'stale' => false, 'never' => true, 'stale_after_seconds' => $threshold, 'status' => 'never', 'details' => null];
        }
        $age = self::age($beat['last_run_at'], $now);
        $stale = $age === null || $age > $threshold;
        $safe = [];
        foreach (['pid', 'poll', 'pinged'] as $k) {
            if (isset($beat['details'][$k]) && is_numeric($beat['details'][$k])) {
                $safe[$k] = (int) $beat['details'][$k];
            }
        }
        return [
            'last_run_at' => $beat['last_run_at'],
            'age_seconds' => $age === null ? null : max(0, $age),
            'stale' => $stale,
            'never' => false,
            'stale_after_seconds' => $threshold,
            'status' => $stale ? 'stale' : 'ok',
            'details' => $safe === [] ? null : $safe,
        ];
    }

    private static function queue(array $row, int $now): array
    {
        $oldest = $row['oldest_pending_at'] ?? null;
        return [
            'pending' => (int) ($row['pending'] ?? 0),
            'running' => (int) ($row['running'] ?? 0),
            'failed_24h' => (int) ($row['failed_24h'] ?? 0),
            'oldest_pending_at' => $oldest,
            'oldest_pending_age_seconds' => self::age($oldest, $now),
        ];
    }

    private static function age(?string $utc, int $now): ?int
    {
        if ($utc === null || $utc === '') {
            return null;
        }
        $ts = strtotime($utc . ' UTC');
        return $ts === false ? null : max(0, $now - $ts);
    }

    public static function bytes(int $bytes): string
    {
        if ($bytes < 1024) {
            return $bytes . ' B';
        }
        $units = ['KB', 'MB', 'GB', 'TB'];
        $value = $bytes / 1024;
        $unit = 0;
        while ($value >= 1024 && $unit < count($units) - 1) {
            $value /= 1024;
            $unit++;
        }
        return ($value >= 100 ? number_format($value, 0) : number_format($value, $value >= 10 ? 1 : 2)) . ' ' . $units[$unit];
    }

    public static function duration(int $seconds): string
    {
        $seconds = max(0, $seconds);
        if ($seconds < 60) {
            return $seconds . 's';
        }
        if ($seconds < 3600) {
            return intdiv($seconds, 60) . 'm ' . ($seconds % 60) . 's';
        }
        if ($seconds < 86400) {
            return intdiv($seconds, 3600) . 'h ' . intdiv($seconds % 3600, 60) . 'm';
        }
        return intdiv($seconds, 86400) . 'd ' . intdiv($seconds % 86400, 3600) . 'h';
    }

    private static function dirBytes(string $dir): int
    {
        if (!is_dir($dir)) {
            return 0;
        }
        $total = 0;
        try {
            $it = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::LEAVES_ONLY
            );
            foreach ($it as $file) {
                if ($file->isLink() || !$file->isFile()) {
                    continue;
                }
                $size = @$file->getSize();
                if ($size !== false) {
                    $total += $size;
                }
            }
        } catch (\Throwable) {
        }
        return $total;
    }
}
