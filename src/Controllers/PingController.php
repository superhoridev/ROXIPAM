<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class PingController
{
    public function targets(): void
    {
        Acl::require('ping', 'read');
        $targets = Database::all(
            'SELECT pt.*, ia.ip, ia.hostname, ia.status, s.name AS subnet_name
             FROM ping_targets pt
             JOIN ip_addresses ia ON ia.id = pt.ip_id
             JOIN subnets s ON s.id = ia.subnet_id
             ORDER BY INET_ATON(ia.ip)'
        );
        $result = array_map(function ($t) {
            $last = Database::get('SELECT latency, reachable, checked_at FROM ping_history WHERE ip_id = ? ORDER BY checked_at DESC LIMIT 1', [$t['ip_id']]);
            $uptime = Database::get(
                "SELECT COUNT(*) AS total, SUM(reachable) AS up FROM ping_history WHERE ip_id = ? AND checked_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)",
                [$t['ip_id']]
            );
            $t['last_check'] = $last ?: null;
            $t['uptime_24h'] = ((int) $uptime['total']) > 0 ? (int) round(((int) $uptime['up'] / (int) $uptime['total']) * 100) : null;
            return $t;
        }, $targets);
        Http::json($result);
    }

    public function addTarget(): void
    {
        Acl::require('ping', 'write');
        $ipId = Http::input('ip_id');
        if (!$ipId) {
            Http::error('ip_id required', 400);
        }
        Database::run('INSERT IGNORE INTO ping_targets (tenant_id, ip_id) VALUES (@tenant, ?)', [$ipId]);
        Http::json(['ok' => true], 201);
    }

    public function removeTarget(string $ipId): void
    {
        Acl::require('ping', 'write');
        Database::run('DELETE FROM ping_targets WHERE ip_id = ?', [$ipId]);
        Database::run('DELETE FROM ping_history WHERE ip_id = ?', [$ipId]);
        Http::json(['ok' => true]);
    }

    public function history(string $ipId): void
    {
        Acl::require('ping', 'read');
        if (Auth::role() === 'client') {
            if (!Auth::groupId()) {
                Http::error('Access denied', 403);
            }
            if (!Database::get('SELECT 1 FROM ip_group_members WHERE ip_id = ? AND group_id = ?', [$ipId, Auth::groupId()])) {
                Http::error('Access denied', 403);
            }
        }
        $hours = (int) Http::query('hours', 24);
        Http::json(Database::all(
            "SELECT latency, reachable, checked_at FROM ping_history
             WHERE ip_id = ? AND checked_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? HOUR)
             ORDER BY checked_at ASC",
            [$ipId, $hours]
        ));
    }
}
