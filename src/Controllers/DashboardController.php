<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Scope;
use App\Support\Settings;
use App\Support\Sql;

final class DashboardController
{

    public function client(): void
    {
        Auth::requireAuth();
        if (!Scope::isClient() || !Auth::groupId()) {
            Http::error('Client access required', 403);
        }
        $client = Scope::clientIps('ia');

        $ips = Database::all(
            'SELECT ia.id, ia.ip, ia.status, ia.hostname, ia.notes, ia.os, s.name AS subnet_name
             FROM ip_addresses ia
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE ia.tenant_id = @tenant' . $client['sql'],
            $client['params']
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
             JOIN ping_targets pt ON pt.ip_id = ia.id AND pt.tenant_id = ia.tenant_id
             JOIN ping_history ph ON ph.ip_id = ia.id AND ph.tenant_id = ia.tenant_id
             WHERE ia.tenant_id = @tenant
               AND ph.id = (SELECT p2.id FROM ping_history p2 WHERE p2.ip_id = ia.id AND p2.tenant_id = ia.tenant_id ORDER BY p2.checked_at DESC LIMIT 1)
               AND ph.reachable = 0" . $client['sql'],
            $client['params']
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
        if (Scope::isClient()) {
            Http::error('Not available for client accounts', 403);
        }
        $subnets = Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant ORDER BY name');

        $totalIps = 0;
        $usedIps = 0;
        $reservedIps = 0;
        $subnetUsage = [];
        $osDistribution = ['windows' => 0, 'linux' => 0, 'ubuntu' => 0, 'debian' => 0, 'centos' => 0, 'almalinux' => 0, 'rocky' => 0, 'fedora' => 0, 'alpine' => 0, 'freebsd' => 0, 'proxmox' => 0, 'other' => 0, 'unknown' => 0];
        $osDistribution += array_fill_keys(array_keys(\App\Scanner\OsCatalog::KEYS), 0);

        foreach ($subnets as $s) {
            $total = IpUtils::getHostCount($s['cidr']);
            $used = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND status = 'in_use'", [$s['id']], 0);
            $reserved = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND status = 'reserved'", [$s['id']], 0);
            if (str_starts_with($s['cidr'], 'custom:')) {
                $total = (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ?', [$s['id']], 0);
            }
            $totalIps += $total;
            $usedIps += $used;
            $reservedIps += $reserved;
            $subnetUsage[] = [
                'name' => $s['name'], 'cidr' => $s['cidr'], 'total' => $total,
                'used' => $used, 'reserved' => $reserved, 'free' => $total - $used - $reserved,
            ];
        }

        foreach (Database::all("SELECT os, COUNT(*) AS cnt FROM ip_addresses WHERE tenant_id = @tenant AND status = 'in_use' GROUP BY os") as $row) {
            $key = $row['os'];
            if (array_key_exists($key, $osDistribution)) {
                $osDistribution[$key] = (int) $row['cnt'];
            } else {
                $osDistribution['other'] += (int) $row['cnt'];
            }
        }

        $nextScanAt = $this->calculateNextScan($subnets);

        $seesIps = Acl::can('ips', 'read');
        Http::json([
            'total_ips' => $totalIps,
            'used_ips' => $usedIps,
            'reserved_ips' => $reservedIps,
            'free_ips' => $totalIps - $usedIps - $reservedIps,
            'subnet_usage' => Acl::can('subnets', 'read') ? $subnetUsage : [],
            'os_distribution' => $seesIps ? $osDistribution : [],
            'services' => $seesIps ? self::services() : null,
            'subnet_count' => count($subnets),
            'next_scan_at' => $nextScanAt,
            'exposure' => Acl::can('exposure', 'read') ? \App\Controllers\ExposureController::counts() : null,
        ]);
    }

    /**
     * What runs on the tenant's in-use addresses: per service name, how many hosts and open ports
     * have it and its most common products, plus totals. Names and products come from scanned
     * hosts; the page prints them through esc().
     */
    private static function services(): array
    {
        $byService = [];
        $hosts = 0;
        $ports = 0;
        $udp = 0;
        foreach (Database::all("SELECT open_ports FROM ip_addresses WHERE tenant_id = @tenant AND status = 'in_use' AND open_ports IS NOT NULL AND open_ports <> '[]'") as $row) {
            $list = json_decode((string) $row['open_ports'], true);
            if (!is_array($list) || $list === []) {
                continue;
            }
            $hosts++;
            $seen = [];
            foreach ($list as $p) {
                if (!is_array($p)) {
                    continue;
                }
                $ports++;
                if (($p['proto'] ?? 'tcp') === 'udp') {
                    $udp++;
                }
                $name = mb_substr(trim((string) ($p['service'] ?? '')) ?: 'unknown', 0, 64);
                $byService[$name] ??= ['service' => $name, 'hosts' => 0, 'ports' => 0, 'products' => []];
                $byService[$name]['ports']++;
                if (!isset($seen[$name])) {
                    $byService[$name]['hosts']++;
                    $seen[$name] = true;
                }
                $product = mb_substr(trim((string) ($p['product'] ?? '')), 0, 80);
                if ($product !== '') {
                    $byService[$name]['products'][$product] = ($byService[$name]['products'][$product] ?? 0) + 1;
                }
            }
        }
        usort($byService, static fn (array $a, array $b): int => [$b['hosts'], $b['ports'], $a['service']] <=> [$a['hosts'], $a['ports'], $b['service']]);
        $top = array_map(static function (array $s): array {
            arsort($s['products']);
            $s['products'] = array_map(static fn ($name, $count) => ['name' => (string) $name, 'count' => $count], array_keys(array_slice($s['products'], 0, 3, true)), array_slice($s['products'], 0, 3, true));
            return $s;
        }, array_slice($byService, 0, 12));
        return ['hosts' => $hosts, 'open_ports' => $ports, 'udp_ports' => $udp, 'distinct' => count($byService), 'top' => $top];
    }

    public function activity(): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            Http::error('Not available for client accounts', 403);
        }
        $limit = Sql::limit(Http::query('limit'), 20, 200);

        $audit = !Acl::can('audit', 'read') ? [] : Database::all(
            "SELECT 'audit' AS source, id, username AS actor, action AS event_type, target, details, created_at
             FROM audit_log WHERE tenant_id = @tenant ORDER BY created_at DESC LIMIT ?",
            [$limit]
        );

        $history = !Acl::can('history', 'read') ? [] : Database::all(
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
             JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE ih.tenant_id = @tenant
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
        if (Scope::isClient()) {
            Http::error('Not available for client accounts', 403);
        }
        $days = (int) Http::query('days', 7);

        $onlinePerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE tenant_id = @tenant AND new_status = 'in_use' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $offlinePerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE tenant_id = @tenant AND new_status = 'free' AND old_status = 'in_use' AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $changesPerDay = Database::all(
            "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM ip_history
             WHERE tenant_id = @tenant AND created_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        );
        $scansPerDay = Database::all(
            "SELECT DATE(started_at) AS day, COUNT(*) AS count FROM scan_jobs
             WHERE tenant_id = @tenant AND started_at IS NOT NULL AND started_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)
             GROUP BY DATE(started_at) ORDER BY day ASC",
            [$days]
        );

        Http::json([
            'online_per_day' => $onlinePerDay,
            'offline_per_day' => $offlinePerDay,
            'changes_per_day' => $changesPerDay,
            'scans_per_day' => $scansPerDay,
            'current' => [
                'used' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND status = 'in_use'", [], 0),
                'reserved' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND status = 'reserved'", [], 0),
                'free' => (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant AND status = 'free'", [], 0),
            ],
        ]);
    }

    public function health(): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            Http::error('Not available for client accounts', 403);
        }

        $dbSize = (int) Database::scalar(
            'SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = ?',
            [env('DB_DATABASE', 'roxy_ipam')],
            0
        );

        $lastScan = Database::get("SELECT * FROM scan_jobs WHERE tenant_id = @tenant AND status = 'completed' ORDER BY completed_at DESC LIMIT 1");
        $settings = Settings::all();
        $uptime = (int) (Database::get("SHOW GLOBAL STATUS LIKE 'Uptime'")['Value'] ?? 0);

        Http::json([
            'db_size_bytes' => $dbSize,
            'db_size_human' => $dbSize < 1024 * 1024
                ? round($dbSize / 1024, 1) . ' KB'
                : round($dbSize / (1024 * 1024), 2) . ' MB',
            'scan_queue' => [
                'pending' => (int) Database::scalar("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = @tenant AND status = 'pending'", [], 0),
                'running' => (int) Database::scalar("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = @tenant AND status = 'running'", [], 0),
                'total' => (int) Database::scalar('SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = @tenant', [], 0),
            ],
            'last_scan' => $lastScan && Acl::can('scans', 'read') ? ['target' => $lastScan['target'], 'completed_at' => $lastScan['completed_at'], 'type' => $lastScan['scan_type']] : null,
            'ping_monitor' => [
                'enabled' => ($settings['ping_monitor_enabled'] ?? 'false') === 'true',
                'active_targets' => (int) Database::scalar('SELECT COUNT(*) FROM ping_targets WHERE tenant_id = @tenant AND enabled = 1', [], 0),
            ],
            'auto_scan' => [
                'enabled' => ($settings['auto_scan_enabled'] ?? 'false') === 'true',
                'interval' => $settings['auto_scan_interval'] ?? 'disabled',
            ],
            'unread_notifications' => \App\Support\Notifications::unreadCounts()['total'],
            'records' => [
                'ips' => (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = @tenant', [], 0),
                'subnets' => (int) Database::scalar('SELECT COUNT(*) FROM subnets WHERE tenant_id = @tenant', [], 0),
                'users' => (int) Database::scalar('SELECT COUNT(*) FROM users WHERE tenant_id = @tenant', [], 0),
                'audit_logs' => (int) Database::scalar('SELECT COUNT(*) FROM audit_log WHERE tenant_id = @tenant', [], 0),
                'history_entries' => (int) Database::scalar('SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant', [], 0),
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
