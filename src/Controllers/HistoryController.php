<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Scoped;
use App\Support\Sql;

final class HistoryController
{

    public function forIp(string $ipId): void
    {
        Acl::require('history', 'read');
        if (Scope::isClient() && !Scope::clientMayAccessIp((int) $ipId)) {
            Http::error('Access denied', 403);
        }
        Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id');
        $limit = Sql::limit(Http::query('limit'), 50, 1000);
        Http::json(Database::all(
            'SELECT * FROM ip_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY created_at DESC LIMIT ?',
            [$ipId, $limit]
        ));
    }

    public function recent(): void
    {
        Acl::require('history', 'read');
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 30, 1000);
        $offset = ($page - 1) * $limit;

        $where = '1=1';
        $params = [];
        if ($subnetId = Http::query('subnet_id')) {
            $where .= ' AND ia.subnet_id = ?';
            $params[] = $subnetId;
        }
        if ($search = Http::query('search')) {
            $where .= " AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!')";
            $params[] = Sql::contains($search);
            $params[] = Sql::contains($search);
        }
        switch (Http::query('change_type')) {
            case 'status': $where .= ' AND ih.old_status != ih.new_status'; break;
            case 'os': $where .= ' AND ih.old_os IS NOT NULL AND ih.new_os IS NOT NULL AND ih.old_os != ih.new_os'; break;
            case 'manual': $where .= " AND ih.changed_by != 'scanner'"; break;
            case 'scanner': $where .= " AND ih.changed_by = 'scanner'"; break;
        }
        if ($from = Http::query('from')) {
            $where .= ' AND ih.created_at >= ?';
            $params[] = $from;
        }
        if ($to = Http::query('to')) {
            $where .= ' AND ih.created_at <= ?';
            $params[] = $to;
        }
        if ($changedBy = Http::query('changed_by')) {
            $where .= ' AND ih.changed_by = ?';
            $params[] = $changedBy;
        }

        $total = (int) Database::scalar(
            "SELECT COUNT(*) FROM ip_history ih
             JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE ih.tenant_id = @tenant AND {$where}",
            $params,
            0
        );
        $history = Database::all(
            "SELECT ih.*, ia.ip, ia.hostname, s.name AS subnet_name, s.id AS subnet_id, s.cidr AS subnet_cidr
             FROM ip_history ih
             JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE ih.tenant_id = @tenant AND {$where} ORDER BY ih.created_at DESC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        Http::json([
            'history' => $history,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function stats(): void
    {
        Acl::require('history', 'read');
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        Http::json([
            'counts' => [
                'today' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND created_at >= UTC_DATE()", [], 0),
                'this_week' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 7 DAY)", [], 0),
                'this_month' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
                'total' => (int) Database::scalar('SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant', [], 0),
            ],
            'top_ips' => Database::all(
                "SELECT ia.id AS ip_id, ia.ip, ia.hostname, s.name AS subnet_name, COUNT(*) AS change_count
                 FROM ip_history ih
                 JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
                 JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
                 WHERE ih.tenant_id = @tenant AND ih.created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)
                 GROUP BY ih.ip_id ORDER BY change_count DESC LIMIT 10"
            ),
            'breakdown' => [
                'status_changes' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND old_status != new_status AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
                'os_changes' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND old_os IS NOT NULL AND new_os IS NOT NULL AND old_os != new_os AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
                'manual' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND changed_by != 'scanner' AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
                'scanner' => (int) Database::scalar("SELECT COUNT(*) FROM ip_history WHERE tenant_id = @tenant AND changed_by = 'scanner' AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
            ],
            'changers' => Database::all(
                "SELECT changed_by, COUNT(*) AS cnt FROM ip_history
                 WHERE tenant_id = @tenant AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)
                 GROUP BY changed_by ORDER BY cnt DESC"
            ),
        ]);
    }

    public function timeline(): void
    {
        Acl::require('history', 'read');
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        $days = (int) Http::query('days', 30);
        Http::json(Database::all(
            "SELECT DATE(created_at) AS day,
                    SUM(CASE WHEN old_status != new_status THEN 1 ELSE 0 END) AS status_changes,
                    SUM(CASE WHEN old_os IS NOT NULL AND new_os IS NOT NULL AND old_os != new_os THEN 1 ELSE 0 END) AS os_changes,
                    COUNT(*) AS total
             FROM ip_history
             WHERE tenant_id = @tenant AND created_at >= DATE_SUB(UTC_DATE(), INTERVAL ? DAY)
             GROUP BY DATE(created_at) ORDER BY day ASC",
            [$days]
        ));
    }

    public function export(): void
    {
        Acl::require('history', 'read');
        $format = Http::query('format', 'csv');
        $days = (int) Http::query('days', 30);
        $client = Scope::clientIps('ia');

        $history = Database::all(
            "SELECT ih.*, ia.ip, ia.hostname, s.name AS subnet_name
             FROM ip_history ih
             JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE ih.tenant_id = @tenant AND ih.created_at >= DATE_SUB(UTC_DATE(), INTERVAL ? DAY){$client['sql']}
             ORDER BY ih.created_at DESC",
            [$days, ...$client['params']]
        );

        if ($format === 'json') {
            Http::send(json_encode($history, JSON_UNESCAPED_SLASHES), 'application/json', ['Content-Disposition' => 'attachment; filename="history-export.json"']);
        }

        $rows = ['Time,IP,Hostname,Subnet,Old Status,New Status,Old OS,New OS,Changed By,Details'];
        foreach ($history as $h) {
            $rows[] = implode(',', [
                $h['created_at'], $h['ip'],
                '"' . str_replace('"', '""', $h['hostname'] ?? '') . '"',
                '"' . $h['subnet_name'] . '"',
                $h['old_status'] ?? '', $h['new_status'], $h['old_os'] ?? '', $h['new_os'] ?? '',
                $h['changed_by'],
                '"' . str_replace('"', '""', $h['details'] ?? '') . '"',
            ]);
        }
        Http::send(implode("\n", $rows), 'text/csv', ['Content-Disposition' => 'attachment; filename="history-export.csv"']);
    }

    public function exportSubnet(string $id): void
    {
        Acl::require('history', 'read');
        $subnet = Scoped::findOr404('subnets', $id, 'Subnet');
        $client = Scope::clientIps('ia');
        $ips = Database::all(
            'SELECT ia.* FROM ip_addresses ia WHERE ia.tenant_id = @tenant AND ia.subnet_id = ?' . $client['sql'] . ' ORDER BY INET_ATON(ia.ip)',
            [$subnet['id'], ...$client['params']]
        );

        if (Http::query('format', 'csv') === 'json') {
            Http::send(
                json_encode(['subnet' => $subnet, 'ips' => $ips], JSON_UNESCAPED_SLASHES),
                'application/json',
                ['Content-Disposition' => "attachment; filename=\"{$subnet['name']}-export.json\""]
            );
        }

        $rows = ['IP,Hostname,Status,OS,Last Seen,Latency,Open Ports,Notes,' . self::DETAIL_HEADER];
        foreach ($ips as $ip) {
            $ports = '';
            $decoded = json_decode($ip['open_ports'] ?? '[]', true);
            if (is_array($decoded)) {
                $ports = implode(';', array_map(fn ($p) => ($p['port'] ?? '') . '/' . ($p['proto'] ?? ''), $decoded));
            }
            $rows[] = implode(',', [
                $ip['ip'],
                '"' . str_replace('"', '""', $ip['hostname'] ?? '') . '"',
                $ip['status'], $ip['os'], $ip['last_seen'] ?? '', $ip['latency'] ?? '',
                '"' . $ports . '"',
                '"' . str_replace('"', '""', $ip['notes'] ?? '') . '"',
                ...self::detailCells($ip),
            ]);
        }
        Http::send(implode("\n", $rows), 'text/csv', ['Content-Disposition' => "attachment; filename=\"{$subnet['name']}-export.csv\""]);
    }

    public function exportAll(): void
    {
        Acl::require('history', 'read');
        $subnets = Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant ORDER BY name');
        $client = Scope::clientIps('ia');
        $allData = array_map(static function ($s) use ($client) {
            $s['ips'] = Database::all(
                'SELECT ia.* FROM ip_addresses ia WHERE ia.tenant_id = @tenant AND ia.subnet_id = ?' . $client['sql'] . ' ORDER BY INET_ATON(ia.ip)',
                [$s['id'], ...$client['params']]
            );
            return $s;
        }, $subnets);
        if (Scope::isClient()) {
            $allData = array_values(array_filter($allData, static fn ($s) => $s['ips'] !== []));
        }

        if (Http::query('format', 'json') === 'csv') {
            $rows = ['Subnet,CIDR,IP,Hostname,Status,OS,Last Seen,Notes,' . self::DETAIL_HEADER];
            foreach ($allData as $s) {
                foreach ($s['ips'] as $ip) {
                    $rows[] = implode(',', [
                        $s['name'], $s['cidr'], $ip['ip'],
                        '"' . ($ip['hostname'] ?? '') . '"',
                        $ip['status'], $ip['os'], $ip['last_seen'] ?? '',
                        '"' . str_replace('"', '""', $ip['notes'] ?? '') . '"',
                        ...self::detailCells($ip),
                    ]);
                }
            }
            Http::send(implode("\n", $rows), 'text/csv', ['Content-Disposition' => 'attachment; filename="ipam-full-export.csv"']);
        }

        Http::send(json_encode($allData, JSON_UNESCAPED_SLASHES), 'application/json', ['Content-Disposition' => 'attachment; filename="ipam-full-export.json"']);
    }

    /** The scan-detail columns appended to both CSV exports (after the columns older exports had). */
    private const DETAIL_HEADER = 'OS Source,OS Match,MAC,Services,Service Details';

    /**
     * The scan-detail cells of one address. Every value comes from scanned hosts, so each cell is
     * quoted, and one that a spreadsheet would read as a formula gets a leading apostrophe.
     */
    private static function detailCells(array $ip): array
    {
        $cell = static function (string $v): string {
            $v = str_replace(["\r", "\n"], ' ', $v);
            if ($v !== '' && in_array($v[0], ['=', '+', '-', '@', "\t"], true)) {
                $v = "'" . $v;
            }
            return '"' . str_replace('"', '""', $v) . '"';
        };
        $ports = json_decode((string) ($ip['open_ports'] ?? '[]'), true);
        $ports = is_array($ports) ? $ports : [];
        $host = json_decode((string) ($ip['host_details'] ?? ''), true);
        $host = is_array($host) ? $host : [];
        $match = $host['os_matches'][0] ?? null;
        $services = [];
        $details = [];
        foreach ($ports as $p) {
            if (!is_array($p)) {
                continue;
            }
            $key = ($p['port'] ?? '') . '/' . ($p['proto'] ?? 'tcp');
            $services[] = trim($key . ' ' . ($p['service'] ?? '') . ' ' . trim(($p['product'] ?? '') . ' ' . ($p['version'] ?? '')));
            $bits = [];
            foreach (['title' => 'title', 'server' => 'server', 'tls_subject' => 'tls', 'tls_not_after' => 'expires', 'banner' => 'banner'] as $k => $label) {
                if (is_string($p['info'][$k] ?? null) && $p['info'][$k] !== '') {
                    $bits[] = $label . '=' . mb_substr($p['info'][$k], 0, 120);
                }
            }
            if (!empty($p['cpe']) && is_array($p['cpe'])) {
                $bits[] = 'cpe=' . implode(' ', $p['cpe']);
            }
            if ($bits) {
                $details[] = $key . ' ' . implode('; ', $bits);
            }
        }
        return [
            $cell((string) ($ip['os_source'] ?? '')),
            $cell(is_array($match) ? ($match['name'] ?? '') . ' (' . (int) ($match['accuracy'] ?? 0) . '%)' : ''),
            $cell(trim(($host['mac'] ?? '') . ' ' . ($host['mac_vendor'] ?? ''))),
            $cell(implode(' | ', $services)),
            $cell(mb_substr(implode(' | ', $details), 0, 4000)),
        ];
    }

    public function scanDiff(): void
    {
        Acl::require('history', 'read');
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        $scan1 = Http::query('scan1');
        $scan2 = Http::query('scan2');
        if (!$scan1 || !$scan2) {
            Http::error('scan1 and scan2 IDs required', 400);
        }
        $job1 = Scoped::find('scan_jobs', $scan1);
        $job2 = Scoped::find('scan_jobs', $scan2);
        if (!$job1 || !$job2) {
            Http::error('Scan job not found', 404);
        }

        $changes = Database::all(
            "SELECT ih.*, ia.ip, ia.hostname FROM ip_history ih
             JOIN ip_addresses ia ON ia.id = ih.ip_id AND ia.tenant_id = ih.tenant_id
             WHERE ih.tenant_id = @tenant AND ih.created_at BETWEEN ? AND ? ORDER BY ih.created_at ASC",
            [$job1['completed_at'] ?? $job1['started_at'], $job2['completed_at'] ?? $job2['started_at']]
        );

        $filter = fn (callable $fn) => count(array_filter($changes, $fn));
        Http::json([
            'scan1' => $job1,
            'scan2' => $job2,
            'changes' => $changes,
            'summary' => [
                'total_changes' => count($changes),
                'went_online' => $filter(fn ($c) => $c['new_status'] === 'in_use' && $c['old_status'] === 'free'),
                'went_offline' => $filter(fn ($c) => $c['new_status'] === 'free' && $c['old_status'] === 'in_use'),
                'os_changes' => $filter(fn ($c) => $c['old_os'] && $c['new_os'] && $c['old_os'] !== $c['new_os']),
            ],
        ]);
    }
}
