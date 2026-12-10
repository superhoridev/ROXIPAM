<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;

final class IpController
{

    public function all(): void
    {
        Acl::require('ips', 'read');

        $page = max(1, (int) Http::query('page', 1));
        $limit = min(200, max(1, (int) Http::query('limit', 50)));
        $offset = ($page - 1) * $limit;

        $where = 'WHERE 1=1';
        $params = [];

        if ($status = Http::query('status')) {
            $where .= ' AND ia.status = ?';
            $params[] = $status;
        }
        if ($os = Http::query('os')) {
            $where .= ' AND ia.os = ?';
            $params[] = $os;
        }
        if ($search = Http::query('search')) {
            $where .= ' AND (ia.ip LIKE ? OR ia.hostname LIKE ? OR ia.os LIKE ? OR ia.open_ports LIKE ? OR ia.vname LIKE ? OR ia.vmid LIKE ? OR ia.vserver LIKE ?)';
            $like = "%{$search}%";
            $params = array_merge($params, [$like, $like, $like, $like, $like, $like, $like]);
        }

        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses ia {$where}", $params, 0);
        $rows = Database::all(
            "SELECT ia.id, ia.ip, ia.hostname, ia.status, ia.os, ia.vmid, ia.vname, ia.vserver, s.name AS subnet_name
             FROM ip_addresses ia
             LEFT JOIN subnets s ON s.id = ia.subnet_id
             {$where}
             ORDER BY INET_ATON(ia.ip) ASC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        Http::json([
            'ips' => $rows,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / max(1, $limit))],
        ]);
    }

    public function listForSubnet(string $subnetId): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        Acl::require('ips', 'read');
        $subnet = Database::get('SELECT * FROM subnets WHERE id = ?', [$subnetId]);
        if (!$subnet) {
            Http::error('Subnet not found', 404);
        }

        $page = max(1, (int) Http::query('page', 1));
        $limit = max(1, (int) Http::query('limit', 50));
        $offset = ($page - 1) * $limit;

        $where = 'WHERE subnet_id = ?';
        $params = [$subnetId];

        if ($status = Http::query('status')) {
            $where .= ' AND status = ?';
            $params[] = $status;
        }
        if ($os = Http::query('os')) {
            $where .= ' AND os = ?';
            $params[] = $os;
        }
        if ($search = Http::query('search')) {
            $where .= ' AND (ip LIKE ? OR hostname LIKE ?)';
            $params[] = "%{$search}%";
            $params[] = "%{$search}%";
        }
        if ($tag = Http::query('tag')) {
            $where .= ' AND ip_addresses.id IN (SELECT ip_id FROM ip_tags WHERE tag_id = ?)';
            $params[] = $tag;
        }

        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses {$where}", $params, 0);
        $rows = Database::all(
            "SELECT * FROM ip_addresses {$where} ORDER BY INET_ATON(ip) ASC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        $ips = array_map(function ($ip) {
            $ip['tags'] = Database::all('SELECT t.* FROM tags t JOIN ip_tags it ON it.tag_id = t.id WHERE it.ip_id = ?', [$ip['id']]);
            $ip['ping_monitored'] = (bool) Database::get('SELECT id FROM ping_targets WHERE ip_id = ?', [$ip['id']]);
            return $ip;
        }, $rows);

        Http::json([
            'subnet' => $subnet,
            'ips' => $ips,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function show(string $id): void
    {
        Auth::requireAuth();
        if (Auth::role() !== 'client') {
            Acl::require('ips', 'read');
        }
        $ip = Database::get(
            'SELECT ip_addresses.*, subnets.name AS subnet_name, subnets.cidr AS subnet_cidr
             FROM ip_addresses JOIN subnets ON subnets.id = ip_addresses.subnet_id
             WHERE ip_addresses.id = ?',
            [$id]
        );
        if (!$ip) {
            Http::error('IP not found', 404);
        }

        if (Auth::role() === 'client') {
            $this->assertClientOwnsIp((int) $ip['id']);
        }

        $ip['tags'] = Database::all('SELECT t.* FROM tags t JOIN ip_tags it ON it.tag_id = t.id WHERE it.ip_id = ?', [$ip['id']]);
        $ip['groups'] = Database::all('SELECT g.id, g.name, g.color FROM ip_groups g JOIN ip_group_members m ON m.group_id = g.id WHERE m.ip_id = ?', [$ip['id']]);
        $ip['ping_monitored'] = (bool) Database::get('SELECT id FROM ping_targets WHERE ip_id = ?', [$ip['id']]);

        Http::json($ip);
    }

    public function bulkUpdate(): void
    {
        Acl::require('ips', 'write');
        $ids = Http::input('ids');
        $status = Http::input('status');
        $notes = Http::input('notes');
        if (!is_array($ids) || count($ids) === 0) {
            Http::error('ids array is required', 400);
        }

        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        Database::transaction(function () use ($ids, $status, $notes, $placeholders) {
            if ($status) {
                $rows = Database::all("SELECT * FROM ip_addresses WHERE id IN ({$placeholders})", $ids);
                foreach ($rows as $ip) {
                    if ($ip['status'] !== $status) {
                        Audit::logIpChange((int) $ip['id'], $ip['status'], $status, null, null, $_SESSION['username'], 'Bulk update');
                    }
                }
                Database::run("UPDATE ip_addresses SET status = ? WHERE id IN ({$placeholders})", [$status, ...$ids]);
            }
            if ($notes !== null) {
                Database::run("UPDATE ip_addresses SET notes = ? WHERE id IN ({$placeholders})", [$notes, ...$ids]);
            }
        });

        Audit::log(Auth::id(), $_SESSION['username'], 'ip.bulk_update', count($ids) . ' IPs', ['status' => $status, 'notes' => $notes !== null]);
        Http::json(['ok' => true, 'updated' => count($ids)]);
    }

    public function update(string $id): void
    {
        Auth::requireAuth();
        $ip = Database::get('SELECT * FROM ip_addresses WHERE id = ?', [$id]);
        if (!$ip) {
            Http::error('IP not found', 404);
        }

        if (Auth::role() === 'client') {
            $this->assertClientOwnsIp((int) $ip['id'], 'Access denied (not your IP)');
            $hostname = Http::input('hostname');
            $notes = Http::input('notes');
            Database::run(
                'UPDATE ip_addresses SET hostname = ?, notes = ? WHERE id = ?',
                [$hostname !== null ? $hostname : $ip['hostname'], $notes !== null ? $notes : $ip['notes'], $ip['id']]
            );
            Audit::log(Auth::id(), $_SESSION['username'], 'ip.client_update', $ip['ip'], ['hostname' => $hostname, 'notes' => $notes]);
            Http::json(Database::get('SELECT * FROM ip_addresses WHERE id = ?', [$ip['id']]));
        }

        if (!Acl::can('ips', 'write')) {
            Http::error('You do not have permission to write IP Addresses.', 403);
        }

        $hostname = Http::input('hostname');
        $status = Http::input('status');
        $notes = Http::input('notes');
        $os = Http::input('os');
        $newStatus = $status ?: $ip['status'];
        $newOs = $os ?: $ip['os'];

        if ($ip['status'] !== $newStatus || $ip['os'] !== $newOs) {
            Audit::logIpChange((int) $ip['id'], $ip['status'], $newStatus, $ip['os'], $newOs, $_SESSION['username'], 'Manual edit');
        }

        Database::run(
            'UPDATE ip_addresses SET hostname = ?, status = ?, notes = ?, os = ? WHERE id = ?',
            [
                $hostname !== null ? $hostname : $ip['hostname'],
                $newStatus,
                $notes !== null ? $notes : $ip['notes'],
                $newOs,
                $id,
            ]
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'ip.update', $ip['ip'], ['hostname' => $hostname, 'status' => $newStatus, 'os' => $newOs]);
        Http::json(Database::get('SELECT * FROM ip_addresses WHERE id = ?', [$id]));
    }

    public function store(): void
    {
        Acl::require('ips', 'write');
        $subnetId = Http::input('subnet_id');
        $ip = Http::input('ip');
        $hostname = Http::input('hostname', '');
        $notes = Http::input('notes', '');
        if (!$subnetId || !$ip) {
            Http::error('subnet_id and ip are required', 400);
        }
        if (!IpUtils::isValidIPv4($ip)) {
            Http::error('Invalid IPv4 address', 400);
        }
        $subnet = Database::get('SELECT * FROM subnets WHERE id = ?', [$subnetId]);
        if (!$subnet) {
            Http::error('Subnet not found', 404);
        }
        if (!str_starts_with($subnet['cidr'], 'custom:') && !IpUtils::ipInSubnet($ip, $subnet['cidr'])) {
            Http::error('IP address is outside the subnet CIDR range', 400);
        }
        if (Database::get('SELECT id FROM ip_addresses WHERE subnet_id = ? AND ip = ?', [$subnetId, $ip])) {
            Http::error('IP already exists in this subnet/pool', 409);
        }

        $res = Database::run(
            'INSERT INTO ip_addresses (tenant_id, subnet_id, ip, hostname, notes) VALUES (@tenant, ?, ?, ?, ?)',
            [$subnetId, $ip, $hostname ?: '', $notes ?: '']
        );
        Audit::log(Auth::id(), $_SESSION['username'], 'ip.create', $ip, ['subnet' => $subnet['name']]);
        Http::json(Database::get('SELECT * FROM ip_addresses WHERE id = ?', [$res->lastInsertRowid]), 201);
    }

    public function destroy(string $id): void
    {
        Acl::require('ips', 'write');
        $ip = Database::get('SELECT * FROM ip_addresses WHERE id = ?', [$id]);
        if (!$ip) {
            Http::error('IP not found', 404);
        }
        Database::run('DELETE FROM ip_addresses WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'], 'ip.delete', $ip['ip']);
        Http::json(['ok' => true]);
    }

    public function import(): void
    {
        Acl::require('ips', 'write');
        $subnetId = Http::input('subnet_id');
        $ips = Http::input('ips');
        if (!$subnetId || !is_array($ips)) {
            Http::error('subnet_id and ips array required', 400);
        }

        $imported = 0;
        Database::transaction(function () use ($ips, $subnetId, &$imported) {
            foreach ($ips as $entry) {
                $ipAddr = is_array($entry) ? ($entry['ip'] ?? '') : $entry;
                if (!is_string($ipAddr) || !IpUtils::isValidIPv4($ipAddr)) {
                    continue;
                }
                Database::run(
                    'INSERT IGNORE INTO ip_addresses (tenant_id, subnet_id, ip, hostname, notes, status) VALUES (@tenant, ?, ?, ?, ?, ?)',
                    [
                        $subnetId,
                        $ipAddr,
                        is_array($entry) ? ($entry['hostname'] ?? '') : '',
                        is_array($entry) ? ($entry['notes'] ?? '') : '',
                        is_array($entry) ? ($entry['status'] ?? 'free') : 'free',
                    ]
                );
                $imported++;
            }
        });

        Audit::log(Auth::id(), $_SESSION['username'], 'ip.import', "{$imported} IPs", ['subnet_id' => $subnetId]);
        Http::json(['ok' => true, 'imported' => $imported]);
    }

    private function assertClientOwnsIp(int $ipId, string $message = 'Access denied'): void
    {
        if (!Auth::groupId()) {
            Http::error($message, 403);
        }
        $member = Database::get('SELECT 1 FROM ip_group_members WHERE ip_id = ? AND group_id = ?', [$ipId, Auth::groupId()]);
        if (!$member) {
            Http::error($message, 403);
        }
    }
}
