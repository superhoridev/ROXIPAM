<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class NotificationController
{
    public function index(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        $page = max(1, (int) Http::query('page', 1));
        $limit = max(1, (int) Http::query('limit', 30));
        $offset = ($page - 1) * $limit;

        $where = '1=1';
        $params = [];
        if (Http::query('unread') === 'true') {
            $where .= ' AND `read` = 0';
        }
        if ($severity = Http::query('severity')) {
            $where .= ' AND severity = ?';
            $params[] = $severity;
        }
        if ($type = Http::query('type')) {
            $where .= ' AND type = ?';
            $params[] = $type;
        }
        if ($search = Http::query('search')) {
            $where .= ' AND (title LIKE ? OR message LIKE ?)';
            $params[] = "%{$search}%";
            $params[] = "%{$search}%";
        }

        $total = (int) Database::scalar("SELECT COUNT(*) FROM notifications WHERE {$where}", $params, 0);
        $notifications = Database::all(
            "SELECT * FROM notifications WHERE {$where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            [...$params, $limit, $offset]
        );

        Http::json([
            'notifications' => $notifications,
            'unreadCount' => (int) Database::scalar('SELECT COUNT(*) FROM notifications WHERE `read` = 0', [], 0),
            'severity_counts' => [
                'info' => (int) Database::scalar("SELECT COUNT(*) FROM notifications WHERE `read` = 0 AND severity = 'info'", [], 0),
                'warning' => (int) Database::scalar("SELECT COUNT(*) FROM notifications WHERE `read` = 0 AND severity = 'warning'", [], 0),
                'danger' => (int) Database::scalar("SELECT COUNT(*) FROM notifications WHERE `read` = 0 AND severity = 'danger'", [], 0),
                'success' => (int) Database::scalar("SELECT COUNT(*) FROM notifications WHERE `read` = 0 AND severity = 'success'", [], 0),
            ],
            'types' => array_column(Database::all('SELECT DISTINCT type FROM notifications ORDER BY type'), 'type'),
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function preview(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::json(['notifications' => [], 'unreadCount' => 0]);
        }
        Http::json([
            'notifications' => Database::all('SELECT * FROM notifications WHERE `read` = 0 ORDER BY created_at DESC LIMIT 5'),
            'unreadCount' => (int) Database::scalar('SELECT COUNT(*) FROM notifications WHERE `read` = 0', [], 0),
        ]);
    }

    public function markRead(string $id): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        Database::run('UPDATE notifications SET `read` = 1 WHERE id = ?', [$id]);
        Http::json(['ok' => true]);
    }

    public function markAllRead(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        Database::run('UPDATE notifications SET `read` = 1 WHERE `read` = 0');
        Http::json(['ok' => true]);
    }

    public function clear(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
        Database::run('DELETE FROM notifications WHERE `read` = 1');
        Http::json(['ok' => true]);
    }
}
