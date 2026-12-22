<?php

namespace App\Controllers;

use App\Scanner\PingHistory;
use App\Scanner\PingMonitor;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Scoped;

final class PingController
{
    public function targets(): void
    {
        Acl::require('ping', 'read');
        $targets = Database::all(
            'SELECT pt.*, ia.ip, ia.hostname, ia.status, s.name AS subnet_name
             FROM ping_targets pt
             JOIN ip_addresses ia ON ia.id = pt.ip_id AND ia.tenant_id = pt.tenant_id
             JOIN subnets s ON s.id = ia.subnet_id AND s.tenant_id = ia.tenant_id
             WHERE pt.tenant_id = @tenant
             ORDER BY INET_ATON(ia.ip)'
        );
        $interval = PingMonitor::current();
        $result = array_map(function ($t) use ($interval) {
            $last = Database::get('SELECT latency, reachable, checked_at FROM ping_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY checked_at DESC LIMIT 1', [$t['ip_id']]);
            $uptime = Database::get(
                "SELECT COUNT(*) AS total, SUM(reachable) AS up FROM ping_history WHERE tenant_id = @tenant AND ip_id = ? AND checked_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)",
                [$t['ip_id']]
            );
            $t['interval_ms'] = $interval * 1000;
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
        Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id');
        Database::run('INSERT IGNORE INTO ping_targets (tenant_id, ip_id) VALUES (@tenant, ?)', [$ipId]);
        Http::json(['ok' => true], 201);
    }

    public function removeTarget(string $ipId): void
    {
        Acl::require('ping', 'write');
        Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id');
        Database::run('DELETE FROM ping_targets WHERE tenant_id = @tenant AND ip_id = ?', [$ipId]);
        Database::run('DELETE FROM ping_history WHERE tenant_id = @tenant AND ip_id = ?', [$ipId]);
        Http::json(['ok' => true]);
    }

    public function pruneHistory(): void
    {
        Acl::require('settings', 'write');
        $cfg = PingHistory::current();
        $result = PingHistory::prune($cfg['keep_days'], $cfg['max_rows']);
        Audit::log(Auth::id(), Auth::username(), 'ping_history.prune', 'Ping history', [
            'deleted' => $result['deleted'],
            'deleted_by_age' => $result['deleted_by_age'],
            'deleted_by_max_rows' => $result['deleted_by_max_rows'],
            'remaining' => $result['remaining'],
            'keep_days' => $result['keep_days'],
            'max_rows' => $result['max_rows'],
            'cutoff' => $result['cutoff'],
        ]);
        Http::json($result);
    }

    public function history(string $ipId): void
    {
        Acl::require('ping', 'read');
        if (!Scope::clientMayAccessIp((int) $ipId)) {
            Http::error('Access denied', 403);
        }
        Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id');
        $hours = (int) Http::query('hours', 24);
        Http::json(Database::all(
            "SELECT latency, reachable, checked_at FROM ping_history
             WHERE tenant_id = @tenant AND ip_id = ? AND checked_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? HOUR)
             ORDER BY checked_at ASC",
            [$ipId, $hours]
        ));
    }
}
