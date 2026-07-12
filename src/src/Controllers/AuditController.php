<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class AuditController
{
    public function index(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        $page = max(1, (int) Http::query('page', 1));
        $limit = max(1, (int) Http::query('limit', 50));
        $offset = ($page - 1) * $limit;

        $where = '1=1';
        $params = [];
        if ($a = Http::query('action')) {
            $where .= ' AND action LIKE ?';
            $params[] = "%{$a}%";
        }
        if ($u = Http::query('username')) {
            $where .= ' AND username LIKE ?';
            $params[] = "%{$u}%";
        }
        if ($t = Http::query('target')) {
            $where .= ' AND target LIKE ?';
            $params[] = "%{$t}%";
        }
        if ($from = Http::query('from')) {
            $where .= ' AND created_at >= ?';
            $params[] = $from;
        }
        if ($to = Http::query('to')) {
            $where .= ' AND created_at <= ?';
            $params[] = $to;
        }

        $total = (int) Database::scalar("SELECT COUNT(*) FROM audit_log WHERE {$where}", $params, 0);
        $logs = Database::all(
            "SELECT * FROM audit_log WHERE {$where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        Http::json([
            'logs' => $logs,
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function stats(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        Http::json([
            'counts' => [
                'today' => (int) Database::scalar("SELECT COUNT(*) FROM audit_log WHERE created_at >= UTC_DATE()", [], 0),
                'this_week' => (int) Database::scalar("SELECT COUNT(*) FROM audit_log WHERE created_at >= DATE_SUB(UTC_DATE(), INTERVAL 7 DAY)", [], 0),
                'this_month' => (int) Database::scalar("SELECT COUNT(*) FROM audit_log WHERE created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)", [], 0),
                'total' => (int) Database::scalar('SELECT COUNT(*) FROM audit_log', [], 0),
            ],
            'actions_per_day' => Database::all(
                "SELECT DATE(created_at) AS day, COUNT(*) AS count FROM audit_log
                 WHERE created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)
                 GROUP BY DATE(created_at) ORDER BY day ASC"
            ),
            'top_users' => Database::all(
                "SELECT username, COUNT(*) AS action_count FROM audit_log
                 WHERE created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)
                 GROUP BY username ORDER BY action_count DESC LIMIT 10"
            ),
            'top_actions' => Database::all(
                "SELECT action, COUNT(*) AS count FROM audit_log
                 WHERE created_at >= DATE_SUB(UTC_DATE(), INTERVAL 30 DAY)
                 GROUP BY action ORDER BY count DESC LIMIT 15"
            ),
            'action_types' => array_column(Database::all('SELECT DISTINCT action FROM audit_log ORDER BY action ASC'), 'action'),
            'usernames' => array_column(Database::all('SELECT DISTINCT username FROM audit_log ORDER BY username ASC'), 'username'),
        ]);
    }

    public function export(): void
    {
        Auth::requireAuth();
        if (Auth::role() !== 'admin') {
            Http::error('Admin access required', 403);
        }
        $format = Http::query('format', 'csv');
        $days = (int) Http::query('days', 30);

        $where = 'created_at >= DATE_SUB(UTC_DATE(), INTERVAL ? DAY)';
        $params = [$days];
        if ($a = Http::query('action')) {
            $where .= ' AND action LIKE ?';
            $params[] = "%{$a}%";
        }
        if ($u = Http::query('username')) {
            $where .= ' AND username LIKE ?';
            $params[] = "%{$u}%";
        }

        $logs = Database::all("SELECT * FROM audit_log WHERE {$where} ORDER BY created_at DESC", $params);

        if ($format === 'json') {
            Http::send(json_encode($logs, JSON_UNESCAPED_SLASHES), 'application/json', ['Content-Disposition' => 'attachment; filename="audit-export.json"']);
        }

        $rows = ['Time,User,Action,Target,Details'];
        foreach ($logs as $l) {
            $rows[] = implode(',', [
                $l['created_at'], $l['username'], $l['action'],
                '"' . str_replace('"', '""', $l['target'] ?? '') . '"',
                '"' . str_replace('"', '""', $l['details'] ?? '') . '"',
            ]);
        }
        Http::send(implode("\n", $rows), 'text/csv', ['Content-Disposition' => 'attachment; filename="audit-export.csv"']);
    }
}
