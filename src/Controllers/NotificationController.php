<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Notifications;

final class NotificationController
{
    public function index(): void
    {
        self::guard();
        $page = max(1, (int) Http::query('page', 1));
        $limit = min(200, max(1, (int) Http::query('limit', 30)));
        $filters = [
            'unread' => Http::query('unread') === 'true',
            'dismissed' => Http::query('dismissed') === 'true',
            'severity' => (string) Http::query('severity', ''),
            'type' => (string) Http::query('type', ''),
            'search' => (string) Http::query('search', ''),
        ];
        [$groups, $total] = Notifications::groups($filters, $limit, ($page - 1) * $limit);
        $unread = Notifications::unreadCounts();

        Http::json([
            'groups' => $groups,
            'unreadCount' => $unread['total'],
            'severity_counts' => $unread['severity'],
            'types' => array_column(Database::all('SELECT DISTINCT type FROM notifications ORDER BY type'), 'type'),
            'window_hours' => Notifications::windowHours(),
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function preview(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::json(['groups' => [], 'unreadCount' => 0]);
        }
        [$groups] = Notifications::groups(['unread' => true], 6, 0);
        Http::json(['groups' => $groups, 'unreadCount' => Notifications::unreadCounts()['total']]);
    }

    public function group(string $id): void
    {
        self::guard();
        $group = Notifications::group((int) $id);
        if ($group === null) {
            Http::error('Notification group not found', 404);
        }
        Http::json(['group' => $group, 'items' => Notifications::items((int) $id), 'limit' => Notifications::ITEMS_LIMIT]);
    }

    public function markGroupRead(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'changed' => Notifications::markGroupRead((int) $id)]);
    }

    public function dismissGroup(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'changed' => Notifications::dismissGroup((int) $id)]);
    }

    public function deleteGroup(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'deleted' => Notifications::deleteGroup((int) $id)]);
    }

    public function markRead(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'changed' => Notifications::markRead((int) $id)]);
    }

    public function dismiss(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'changed' => Notifications::dismiss((int) $id)]);
    }

    public function delete(string $id): void
    {
        self::guard();
        Http::json(['ok' => true, 'deleted' => Notifications::delete((int) $id)]);
    }

    public function markAllRead(): void
    {
        self::guard();
        Http::json(['ok' => true, 'changed' => Notifications::markAllRead()]);
    }

    public function clear(): void
    {
        self::guard();
        Http::json(['ok' => true, 'deleted' => Notifications::clearRead()]);
    }

    public function settings(): void
    {
        self::guard();
        Http::json([
            'window_hours' => Notifications::windowHours(),
            'dedupe' => (object) Notifications::dedupeSettings(),
            'defaults' => ['window_hours' => Notifications::DEFAULT_WINDOW_HOURS, 'dedupe' => Notifications::DEFAULT_DEDUPE],
            'types' => Notifications::types(),
        ]);
    }

    private static function guard(): void
    {
        Auth::requireAuth();
        if (Auth::role() === 'client') {
            Http::error('Access denied', 403);
        }
    }
}
