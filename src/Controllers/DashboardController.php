<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Settings;

final class DashboardController
{

    public function client(): void
    {
        Auth::requireAuth();
        if (Auth::role() !== 'client' || !Auth::groupId()) {
            Http::error('Client access required', 403);
        }
        $groupId = Auth::groupId();

        $ips = Database::all(
            'SELECT ia.id, ia.ip, ia.status, ia.hostname, ia.notes, ia.os, s.name AS subnet_name
             FROM ip_addresses ia
             JOIN ip_group_members igm ON igm.ip_id = ia.id
             JOIN subnets s ON s.id = ia.subnet_id
             WHERE igm.group_id = ?',
            [$groupId]
        );

        $online = 0;
        $offline = 0;
        foreach ($ips as $ip) {
            if ($ip['status'] === 'in_use') {
                $online++;
            } elseif (in_array($ip['status'], ['free', 'reserved'], true)) {
                $offline++;
            }
        }

        $incidents = Database::all(
            "SELECT ia.ip, ph.checked_at AS last_checked, 'Unreachable' AS error_msg
             FROM ip_addresses ia
             JOIN ip_group_members igm ON igm.ip_id = ia.id
             JOIN ping_targets pt ON pt.ip_id = ia.id
             JOIN ping_history ph ON ph.ip_id = ia.id
             WHERE igm.group_id = ?
               AND ph.id = (SELECT id FROM ping_history WHERE ip_id = ia.id ORDER BY checked_at DESC LIMIT 1)
               AND ph.reachable = 0",
            [$groupId]
        );

        Http::json([
            'total_ips'  => count($ips),
            'online_ips' => $online,
            'offline_ips' => $offline,
            'ips' => $ips,
            'incidents' => $incidents,
        ]);
    }

    public function index(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Not available for client accounts', 403);
        }
        $subnets = Database::all('SELECT * FROM subnets ORDER BY name');

        $totalIps = 0;
        $usedIps = 0;
        $reservedIps = 0;
        $subnetUsage = [];
        $osDistribution = ['windows' => 0, 'linux' => 0, 'ubuntu' => 0, 'debian' => 0, 'centos' => 0, 'almalinux' => 0, 'rocky' => 0, 'fedora' => 0, 'alpine' => 0, 'freebsd' => 0, 'proxmox' => 0, 'other' => 0, 'unknown' => 0];

        foreach ($subnets as $s) {
            $total = IpUtils::getHostCount($s['cidr']);
            $used = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ? AND status = 'in_use'", [$s['id']], 0);
            $reserved = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ? AND status = 'reserved'", [$s['id']], 0);
            if (str_starts_with($s['cidr'], 'custom:')) {
                $total = (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ?', [$s['id']], 0);
            }
            $totalIps += $total;
            $usedIps += $used;
            $reservedIps += $reserved;
            $subnetUsage[] = [
                'name' => $s['name'], 'cidr' => $s['cidr'], 'total' => $total,
                'used' => $used, 'reserved' => $reserved, 'free' => $total - $used - $reserved,
            ];
        }

        foreach (Database::all("SELECT os, COUNT(*) AS cnt FROM ip_addresses WHERE status = 'in_use' GROUP BY os") as $row) {
            $key = $row['os'];
            if (array_key_exists($key, $osDistribution)) {
                $osDistribution[$key] = (int) $row['cnt'];
            } else {
                $osDistribution['other'] += (int) $row['cnt'];
            }
        }

        $nextScanAt = $this->calculateNextScan($subnets);

        Http::json([
            'total_ips' => $totalIps,
            'used_ips' => $usedIps,
            'reserved_ips' => $reservedIps,
            'free_ips' => $totalIps - $usedIps - $reservedIps,
            'subnet_usage' => $subnetUsage,
            'os_distribution' => $osDistribution,
            'subnet_count' => count($subnets),
            'next_scan_at' => $nextScanAt,
            'exposure' => \App\Support\Acl::can('exposure', 'read') ? \App\Controllers\ExposureController::counts() : null,
        ]);
    }

    public function activity(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Not available for client accounts', 403);
        }
        $limit = (int) Http::query('limit', 20);

        $audit = Database::all(
            "SELECT 'audit' AS source, id, username AS actor, action AS event_type, target, details, created_at
             FROM audit_log ORDER BY created_at DESC LIMIT ?",
            [$limit]
        );

        $history = Database::all(
            "SELECT 'history' AS source, ih.id, ih.changed_by AS actor,
                    CASE
                        WHEN ih.old_status != ih.new_status THEN 'ip.status_change'
                        WHEN ih.old_os != ih.new_os THEN 'ip.os_change'
                        ELSE 'ip.change'
                    END AS event_type,
                    ia.ip AS target,
                    JSON_OBJECT('old_status', ih.old_status, 'new_status', ih.new_status,
                                'old_os', ih.old_os, 'new_os', ih.new_os, 'subnet', s.name) AS details,
                    ih.created_at
             FROM ip_history ih
             JOIN ip_addresses ia ON ia.id = ih.ip_id
             JOIN subnets s ON s.id = ia.subnet_id
             ORDER BY ih.created_at DESC LIMIT ?",
            [$limit]
        );

        $merged = array_merge($audit, $history);
        usort($merged, fn ($a, $b) => strtotime($b['created_at']) <=> strtotime($a['created_at']));
        Http::json(array_slice($merged, 0, $limit));
    }

    public function trends(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Not available for client accounts', 403);
        }
        $days = (int) Http::query('days', 7);

        $onlinePerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE new_status = 'in_use' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $offlinePerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE new_status = 'free' AND old_status = 'in_use' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $changesPerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $scansPerDay = Database::all(
            "SELECT DATE(started_at) AS day, COUNT(*) AS count FROM scan_jobs
             WHERE started_at IS NOT NULL AND started_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(started_at) ORDER BY day ASC",
            [$days]
        );

        Http::json([
            'online_per_day' => $onlinePerDay,
            'offline_per_day' => $offlinePerDay,
            'changes_per_day' => $changesPerDay,
            'scans_per_day' => $scansPerDay,
            'current' => [
                'used' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE status = 'in_use'", [], 0),
                'reserved' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE status = 'reserved'", [], 0),
                'free' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE status = 'free'", [], 0),
            ],
        ]);
    }

    public function health(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Not available for client accounts', 403);
        }

        $dbSize = (int) Database::scalar(
            'SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = ?',
            [env('DB_DATABASE', 'roxy_ipam')],
            0
        );

        $lastScan = Database::get("SELECT * FROM scan_jobs WHERE status = 'completed' ORDER BY completed_at DESC LIMIT 1");
        $settings = Settings::all();
        $uptime = (int) (Database::get("SHOW GLOBAL STATUS LIKE 'Uptime'")['Value'] ?? 0);

        Http::json([
            'db_size_bytes' => $dbSize,
            'db_size_human' => $dbSize < 1024 * 1024
                ? round($dbSize / 1024, 1) . ' KB'
                : round($dbSize / (1024 * 1024), 2) . ' MB',
            'scan_queue' => [
                'pending' => (int) Database::scalar("SELECT COUNT(*) FROM scan_jobs WHERE status = 'pending'", [], 0),
                'running' => (int) Database::scalar("SELECT COUNT(*) FROM scan_jobs WHERE status = 'running'", [], 0),
                'total' => (int) Database::scalar('SELECT COUNT(*) FROM scan_jobs', [], 0),
            ],
            'last_scan' => $lastScan ? ['target' => $lastScan['target'], 'completed_at' => $lastScan['completed_at'], 'type' => $lastScan['scan_type']] : null,
            'ping_monitor' => [
                'enabled' => ($settings['ping_monitor_enabled'] ?? 'false') === 'true',
                'active_targets' => (int) Database::scalar('SELECT COUNT(*) FROM ping_targets WHERE enabled = 1', [], 0),
            ],
            'auto_scan' => [
                'enabled' => ($settings['auto_scan_enabled'] ?? 'false') === 'true',
                'interval' => $settings['auto_scan_interval'] ?? 'disabled',
            ],
            'unread_notifications' => (int) Database::scalar('SELECT COUNT(*) FROM notifications WHERE `read` = 0', [], 0),
            'records' => [
                'ips' => (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses', [], 0),
                'subnets' => (int) Database::scalar('SELECT COUNT(*) FROM subnets', [], 0),
                'users' => (int) Database::scalar('SELECT COUNT(*) FROM users', [], 0),
                'audit_logs' => (int) Database::scalar('SELECT COUNT(*) FROM audit_log', [], 0),
                'history_entries' => (int) Database::scalar('SELECT COUNT(*) FROM ip_history', [], 0),
            ],
            'server_uptime_seconds' => $uptime,
            'server_uptime_human' => intdiv($uptime, 3600) . 'h ' . intdiv($uptime % 3600, 60) . 'm',
        ]);
    }

    private function calculateNextScan(array $subnets): ?string
    {
        try {
            $settings = Settings::all();
            if (($settings['auto_scan_enabled'] ?? '') !== 'true') {
                return null;
            }
            $interval = $settings['auto_scan_interval'] ?? 'disabled';
            if ($interval === 'disabled') {
                return null;
            }
            $hours = (int) str_replace('h', '', $interval);
            if ($hours <= 0) {
                return null;
            }
            $intervalSec = $hours * 3600;
            $now = time();
            $earliest = null;
            foreach ($subnets as $s) {
                $next = $now;
                if (!empty($s['last_scan_at'])) {
                    $next = strtotime($s['last_scan_at'] . ' UTC') + $intervalSec;
                }
                if ($earliest === null || $next < $earliest) {
                    $earliest = $next;
                }
            }
            return $earliest !== null ? gmdate('c', $earliest) : null;
        } catch (\Throwable) {
            return null;
        }
    }
}
