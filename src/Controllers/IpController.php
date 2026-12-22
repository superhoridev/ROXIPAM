<?php

namespace App\Controllers;

use App\Hypervisor\FreeGuard;
use App\Hypervisor\GuestState;
use App\Support\AddressCounts;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Reservations;
use App\Support\Scope;
use App\Support\Scoped;
use App\Support\Sql;

final class IpController
{
    public const STATUSES = ['free', 'in_use', 'reserved'];

    public function all(): void
    {
        Acl::require('ips', 'read');

        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 50, 200);
        $offset = ($page - 1) * $limit;

        $where = '';
        $params = [];

        if ($status = Http::query('status')) {
            if ($status === 'offline') {
                $where .= " AND ia.status = 'free' AND ia.vmid IS NOT NULL AND ia.vmid <> ''";
            } elseif ($status === 'free') {
                $where .= " AND ia.status = 'free' AND (ia.vmid IS NULL OR ia.vmid = '')";
            } else {
                $where .= ' AND ia.status = ?';
                $params[] = $status;
            }
        }
        if (Http::query('reservation') === 'expired') {
            $where .= " AND ia.status = 'reserved' AND ia.reserved_until < UTC_DATE()";
        }
        if ($os = Http::query('os')) {
            $where .= ' AND ia.os = ?';
            $params[] = $os;
        }
        if ($search = Http::query('search')) {
            $where .= " AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!' OR ia.os LIKE ? ESCAPE '!' OR ia.open_ports LIKE ? ESCAPE '!'"
                . " OR ia.vname LIKE ? ESCAPE '!' OR ia.vmid LIKE ? ESCAPE '!' OR ia.vserver LIKE ? ESCAPE '!')";
            $like = Sql::contains($search);
            $params = array_merge($params, [$like, $like, $like, $like, $like, $like, $like]);
        }
        $client = Scope::clientIps('ia');
        $where .= $client['sql'];
        $params = [...$params, ...$client['params']];

        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = @tenant{$where}", $params, 0);
        $rows = Database::all(
            "SELECT ia.id, ia.ip, ia.hostname, ia.status, ia.reserved_until, ia.os, ia.vmid, ia.vname, ia.vserver, ia.virt_orphaned_at, s.name AS subnet_name, " . GuestState::COLUMNS . "
             FROM ip_addresses ia
             LEFT JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id" . GuestState::JOINS . "
             WHERE ia.tenant_id = @tenant{$where}
             ORDER BY INET_ATON(ia.ip) ASC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );
        $fresh = GuestState::freshMinutes();
        $rows = array_map(static fn (array $r): array => GuestState::decorate($r, $fresh), $rows);

        Http::json([
            'ips' => $rows,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / max(1, $limit))],
        ]);
    }

    public function listForSubnet(string $subnetId): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        Acl::require('ips', 'read');
        $subnet = Scoped::findOr404('subnets', $subnetId, 'Subnet');

        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 50, 65536);
        $offset = ($page - 1) * $limit;

        $where = ' AND ia.subnet_id = ?';
        $params = [$subnetId];

        if ($status = Http::query('status')) {
            if ($status === 'offline') {
                $where .= " AND ia.status = 'free' AND ia.vmid IS NOT NULL AND ia.vmid <> ''";
            } elseif ($status === 'free') {
                $where .= " AND ia.status = 'free' AND (ia.vmid IS NULL OR ia.vmid = '')";
            } else {
                $where .= ' AND ia.status = ?';
                $params[] = $status;
            }
        }
        if (Http::query('reservation') === 'expired') {
            $where .= " AND ia.status = 'reserved' AND ia.reserved_until < UTC_DATE()";
        }
        if ($os = Http::query('os')) {
            $where .= ' AND ia.os = ?';
            $params[] = $os;
        }
        if ($search = Http::query('search')) {
            $where .= " AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!')";
            $params[] = Sql::contains($search);
            $params[] = Sql::contains($search);
        }
        if ($tag = Http::query('tag')) {
            $where .= ' AND ia.id IN (SELECT it.ip_id FROM ip_tags it WHERE it.tenant_id = @tenant AND it.tag_id = ?)';
            $params[] = $tag;
        }

        $total = (int) Database::scalar("SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = @tenant{$where}", $params, 0);
        $rows = Database::all(
            'SELECT ia.*, ' . GuestState::COLUMNS . ' FROM ip_addresses ia' . GuestState::JOINS . " WHERE ia.tenant_id = @tenant{$where} ORDER BY INET_ATON(ia.ip) ASC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        $fresh = GuestState::freshMinutes();
        $ips = array_map(function ($ip) use ($fresh) {
            $ip = GuestState::decorate($ip, $fresh);
            $ip['tags'] = $this->tagsOf((int) $ip['id']);
            $ip['ping_monitored'] = $this->pingMonitored((int) $ip['id']);
            return $ip;
        }, $rows);

        Http::json([
            'subnet' => $subnet,
            'counts' => AddressCounts::forSubnet($subnet),
            'reservation_default_until' => Reservations::defaultUntil(),
            'ips' => $ips,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function show(string $id): void
    {
        Auth::requireAuth();
        if (!Scope::isClient()) {
            Acl::require('ips', 'read');
        }
        $ip = Database::get(
            'SELECT ia.*, s.name AS subnet_name, s.cidr AS subnet_cidr, ' . GuestState::COLUMNS . '
             FROM ip_addresses ia JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id' . GuestState::JOINS . '
             WHERE ia.id = ? AND ia.tenant_id = @tenant',
            [$id]
        );
        if (!$ip) {
            Http::error('IP not found', 404);
        }
        $ip = GuestState::decorate($ip);
        $ip['flapping'] = Scope::isClient() ? null : Database::get(
            "SELECT occurrence_id AS id, flaps, last_at FROM notification_groups WHERE tenant_id = @tenant AND flaps >= 2 AND subject_min = ? AND subject_max = ?
             ORDER BY last_at DESC LIMIT 1",
            [$ip['ip'], $ip['ip']]
        );

        $this->assertClientOwnsIp((int) $ip['id']);

        $ip['tags'] = $this->tagsOf((int) $ip['id']);
        $ip['groups'] = Database::all(
            'SELECT g.id, g.name, g.color FROM ip_groups g
             JOIN ip_group_members m ON m.group_id = g.id AND m.tenant_id = g.tenant_id
             WHERE g.tenant_id = @tenant AND m.ip_id = ?',
            [$ip['id']]
        );
        $ip['ping_monitored'] = $this->pingMonitored((int) $ip['id']);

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
        if ($status !== null && $status !== '' && !in_array($status, self::STATUSES, true)) {
            Http::error('status must be one of: ' . implode(', ', self::STATUSES), 422);
        }

        if ($status !== 'reserved') {
            Reservations::refuseWithoutReserved(Http::body());
        }

        $targetIds = array_values(array_unique(array_map('intval', $ids)));
        $placeholders = implode(',', array_fill(0, count($targetIds), '?'));
        $rows = Database::all("SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND id IN ({$placeholders})", $targetIds);
        if (count($rows) !== count($targetIds)) {
            Http::error('IP not found', 404);
        }
        $client = Scope::clientIps('ia');
        if ($client['sql'] !== '') {
            $visible = (int) Database::scalar(
                "SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = @tenant AND ia.id IN ({$placeholders})" . $client['sql'],
                [...$targetIds, ...$client['params']],
                0
            );
            if ($visible !== count($targetIds)) {
                Http::error('Access denied (not your IP)', 403);
            }
        }
        $byEnd = [];
        if ($status === 'reserved') {
            foreach ($rows as $r) {
                $byEnd[Reservations::untilFromBody(Http::body(), $r) ?? ''][] = (int) $r['id'];
            }
        }
        $checks = [];
        if ($status === 'free') {
            $need = array_values(array_filter($rows, static fn (array $r): bool => $r['status'] !== 'free' || self::linked($r)));
            $checks = $need ? FreeGuard::decide($need, Auth::id(), Auth::username()) : [];
            $blocked = array_values(array_filter($checks, static fn (array $d): bool => $d['outcome'] === FreeGuard::BLOCKED));
            if ($blocked) {
                Audit::log(Auth::id(), Auth::username(), 'ip.bulk_update_refused', count($targetIds) . ' IPs', [
                    'status' => $status, 'blocked' => array_map(static fn (array $d) => ['ip' => $d['ip'], 'code' => $d['code']], $blocked),
                ]);
                $limited = array_filter($blocked, static fn (array $d) => $d['code'] === 'rate_limited') !== [];
                Http::json([
                    'error' => count($blocked) . ' of ' . count($targetIds) . ' addresses cannot be set free, so nothing was changed. ' . FreeGuard::sentence($blocked[0]),
                    'blocked' => $blocked,
                    'checks' => array_values($checks),
                ], $limited ? 429 : 409);
            }
        }
        try {
            Database::transaction(function () use ($rows, $targetIds, $status, $notes, $placeholders, $checks, $byEnd) {
                if ($status === 'free') {
                    foreach ($rows as $ip) {
                        if (isset($checks[(int) $ip['id']]) && !FreeGuard::apply($ip, $checks[(int) $ip['id']], (string) (Auth::username() ?? 'user'), 'Bulk update')) {
                            throw new \DomainException($ip['ip']);
                        }
                    }
                } elseif ($status) {
                    foreach ($rows as $ip) {
                        if ($ip['status'] !== $status) {
                            Audit::logIpChange((int) $ip['id'], $ip['status'], $status, null, null, Auth::username(), 'Bulk update');
                        }
                    }
                    if ($status !== 'reserved') {
                        $byEnd = ['' => $targetIds];
                    }
                    foreach ($byEnd as $until => $endIds) {
                        $until = $until === '' ? null : (string) $until;
                        Database::run(
                            'UPDATE ip_addresses SET reservation_notice = IF(reserved_until <=> ?, reservation_notice, NULL), reserved_until = ?, status = ? WHERE tenant_id = @tenant AND id IN (' . implode(',', array_fill(0, count($endIds), '?')) . ')',
                            [$until, $until, $status, ...$endIds]
                        );
                    }
                }
                if ($notes !== null) {
                    Database::run("UPDATE ip_addresses SET notes = ? WHERE tenant_id = @tenant AND id IN ({$placeholders})", [$notes, ...$targetIds]);
                }
            });
        } catch (\DomainException $e) {
            Http::error("{$e->getMessage()} changed while the hypervisors were being asked (a sync or another edit); nothing was changed. Reload and try again.", 409);
        }

        $offline = array_values(array_filter($checks, static fn (array $d): bool => $d['outcome'] === FreeGuard::OFFLINE));
        Audit::log(Auth::id(), Auth::username(), 'ip.bulk_update', count($ids) . ' IPs', ['status' => $status, 'notes' => $notes !== null] + ($status === 'reserved' ? ['reserved_until' => array_map(static fn ($d) => $d === '' ? null : $d, array_keys($byEnd))] : []) + ['offline' => array_column($offline, 'ip')]);
        Http::json(['ok' => true, 'updated' => count($ids), 'offline' => $offline, 'checks' => array_values($checks)]);
    }

    public function update(string $id): void
    {
        Auth::requireAuth();
        $ip = Scoped::findOr404('ip_addresses', $id, 'IP');

        if (Scope::isClient()) {
            $this->assertClientOwnsIp((int) $ip['id'], 'Access denied (not your IP)');
            $hostname = Http::input('hostname');
            $notes = Http::input('notes');
            Database::run(
                'UPDATE ip_addresses SET hostname = ?, notes = ? WHERE id = ? AND tenant_id = @tenant',
                [$hostname !== null ? $hostname : $ip['hostname'], $notes !== null ? $notes : $ip['notes'], $ip['id']]
            );
            Audit::log(Auth::id(), Auth::username(), 'ip.client_update', $ip['ip'], ['hostname' => $hostname, 'notes' => $notes]);
            Http::json(Scoped::find('ip_addresses', $ip['id']));
        }

        if (!Acl::can('ips', 'write')) {
            Http::error('You do not have permission to write IP Addresses.', 403);
        }

        $hostname = Http::input('hostname');
        $status = Http::input('status');
        $notes = Http::input('notes');
        $os = Http::input('os');
        if ($status !== null && $status !== '' && !in_array($status, self::STATUSES, true)) {
            Http::error('status must be one of: ' . implode(', ', self::STATUSES), 422);
        }
        $newStatus = $status ?: $ip['status'];
        $newOs = $os ?: $ip['os'];
        $until = null;
        if ($newStatus === 'reserved') {
            $until = Reservations::untilFromBody(Http::body(), $ip);
        } else {
            Reservations::refuseWithoutReserved(Http::body());
        }

        $check = null;
        if ($newStatus === 'free' && ($ip['status'] !== 'free' || ($status === 'free' && self::linked($ip)))) {
            $check = FreeGuard::decide([$ip], Auth::id(), Auth::username())[(int) $ip['id']];
            if ($check['outcome'] === FreeGuard::BLOCKED) {
                Audit::log(Auth::id(), Auth::username(), 'ip.update_refused', $ip['ip'], ['status' => 'free', 'code' => $check['code']]);
                Http::json(['error' => $check['reason'], 'code' => $check['code'], 'free_check' => $check], $check['code'] === 'rate_limited' ? 429 : 409);
            }
        }

        $saved = Database::transaction(function () use ($ip, $id, $check, $hostname, $notes, $newStatus, $newOs, $until): bool {
            if ($check !== null && !FreeGuard::apply($ip, $check, (string) (Auth::username() ?? 'user'), 'Manual edit')) {
                return false;
            }
            if ($check === null && ($ip['status'] !== $newStatus || $ip['os'] !== $newOs)) {
                Audit::logIpChange((int) $ip['id'], $ip['status'], $newStatus, $ip['os'], $newOs, Auth::username(), 'Manual edit');
            } elseif ($check !== null && $ip['os'] !== $newOs) {
                Audit::logIpChange((int) $ip['id'], 'free', 'free', $ip['os'], $newOs, Auth::username(), 'Manual edit');
            }
            Database::run(
                'UPDATE ip_addresses SET hostname = ?, notes = ?, os = ?, os_source = ?'
                . ($check === null ? ', status = ?, reservation_notice = IF(reserved_until <=> ?, reservation_notice, NULL), reserved_until = ?' : '') . ' WHERE id = ? AND tenant_id = @tenant',
                [
                    $hostname !== null ? $hostname : $ip['hostname'],
                    $notes !== null ? $notes : $ip['notes'],
                    $newOs,
                    $newOs !== $ip['os'] ? 'manual' : ($ip['os_source'] ?? null),
                    ...($check === null ? [$newStatus, $until, $until] : []),
                    $id,
                ]
            );
            return true;
        });
        if (!$saved) {
            Http::error('This IP changed while its hypervisor was being asked (a sync or another edit); nothing was changed. Reload and try again.', 409);
        }
        Audit::log(Auth::id(), Auth::username(), 'ip.update', $ip['ip'], ['hostname' => $hostname, 'status' => $check === null ? $newStatus : 'free', 'reserved_until' => $until, 'os' => $newOs, 'free_check' => $check['outcome'] ?? null]);
        $row = Scoped::find('ip_addresses', $id);
        if ($check !== null) {
            $row['free_check'] = $check;
        }
        Http::json($row);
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
        $subnet = Scoped::findOr404('subnets', $subnetId, 'Subnet');
        if (!str_starts_with($subnet['cidr'], 'custom:') && !IpUtils::ipInSubnet($ip, $subnet['cidr'])) {
            Http::error('IP address is outside the subnet CIDR range', 400);
        }
        if (Database::get('SELECT id FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND ip = ?', [$subnetId, $ip])) {
            Http::error('IP already exists in this subnet/pool', 409);
        }

        $res = Database::run(
            'INSERT INTO ip_addresses (tenant_id, subnet_id, ip, hostname, notes) VALUES (@tenant, ?, ?, ?, ?)',
            [$subnetId, $ip, $hostname ?: '', $notes ?: '']
        );
        Audit::log(Auth::id(), Auth::username(), 'ip.create', $ip, ['subnet' => $subnet['name']]);
        Http::json(Scoped::find('ip_addresses', $res->lastInsertRowid), 201);
    }

    public function destroy(string $id): void
    {
        Acl::require('ips', 'write');
        $ip = Scoped::findOr404('ip_addresses', $id, 'IP');
        $this->assertClientOwnsIp((int) $ip['id'], 'Access denied (not your IP)');
        Database::run('DELETE FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'ip.delete', $ip['ip']);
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
        Scoped::findOr404('subnets', $subnetId, 'Subnet');

        $imported = 0;
        Database::transaction(function () use ($ips, $subnetId, &$imported) {
            $until = Reservations::defaultUntil();
            foreach ($ips as $entry) {
                $ipAddr = is_array($entry) ? ($entry['ip'] ?? '') : $entry;
                if (!is_string($ipAddr) || !IpUtils::isValidIPv4($ipAddr)) {
                    continue;
                }
                Database::run(
                    'INSERT IGNORE INTO ip_addresses (tenant_id, subnet_id, ip, hostname, notes, status, reserved_until) VALUES (@tenant, ?, ?, ?, ?, ?, ?)',
                    [
                        $subnetId,
                        $ipAddr,
                        is_array($entry) ? ($entry['hostname'] ?? '') : '',
                        is_array($entry) ? ($entry['notes'] ?? '') : '',
                        is_array($entry) ? ($entry['status'] ?? 'free') : 'free',
                        is_array($entry) && ($entry['status'] ?? null) === 'reserved' ? $until : null,
                    ]
                );
                $imported++;
            }
        });

        Audit::log(Auth::id(), Auth::username(), 'ip.import', "{$imported} IPs", ['subnet_id' => $subnetId]);
        Http::json(['ok' => true, 'imported' => $imported]);
    }

    private static function linked(array $ip): bool
    {
        return ($ip['vmid'] ?? null) !== null && (string) $ip['vmid'] !== '';
    }

    private function assertClientOwnsIp(int $ipId, string $message = 'Access denied'): void
    {
        if (!Scope::clientMayAccessIp($ipId)) {
            Http::error($message, 403);
        }
    }

    private function tagsOf(int $ipId): array
    {
        return Database::all(
            'SELECT t.* FROM tags t JOIN ip_tags it ON it.tag_id = t.id AND it.tenant_id = t.tenant_id WHERE t.tenant_id = @tenant AND it.ip_id = ?',
            [$ipId]
        );
    }

    private function pingMonitored(int $ipId): bool
    {
        return (bool) Database::get('SELECT id FROM ping_targets WHERE tenant_id = @tenant AND ip_id = ?', [$ipId]);
    }
}
