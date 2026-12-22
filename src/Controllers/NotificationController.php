<?php

namespace App\Controllers;

use App\Hypervisor\GuestAlerts;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Notifications;
use App\Support\Scope;
use App\Support\Scoped;
use App\Support\Sql;

final class NotificationController
{
    public function index(): void
    {
        self::guard();
        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 30, 200);
        $filters = [
            'unread' => Http::query('unread') === 'true',
            'dismissed' => Http::query('dismissed') === 'true',
            'flapping' => Http::query('flapping') === 'true',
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
            'types' => array_column(Database::all('SELECT DISTINCT type FROM notifications WHERE tenant_id = @tenant ORDER BY type'), 'type'),
            'window_hours' => Notifications::windowHours(),
            'flapping_count' => Notifications::flappingCount(),
            'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)],
        ]);
    }

    public function preview(): void
    {
        Auth::requireAuth();
        if (Scope::isClient() || !Acl::can('alerts', 'read')) {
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
        self::guard('write');
        Http::json(['ok' => true, 'changed' => Notifications::markGroupRead(self::groupId($id))]);
    }

    public function dismissGroup(string $id): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'changed' => Notifications::dismissGroup(self::groupId($id))]);
    }

    public function deleteGroup(string $id): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'deleted' => Notifications::deleteGroup(self::groupId($id))]);
    }

    public function markRead(string $id): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'changed' => Notifications::markRead(self::itemId($id))]);
    }

    public function dismiss(string $id): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'changed' => Notifications::dismiss(self::itemId($id))]);
    }

    public function delete(string $id): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'deleted' => Notifications::delete(self::itemId($id))]);
    }

    public function markAllRead(): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'changed' => Notifications::markAllRead()]);
    }

    public function clear(): void
    {
        self::guard('write');
        Http::json(['ok' => true, 'deleted' => Notifications::clearRead()]);
    }

    /** Also part of the Settings page, so settings read is enough. */
    public function settings(): void
    {
        Auth::requireAuth();
        if (Scope::isClient() || !Acl::can('settings', 'read')) {
            self::guard();
        }
        Http::json([
            'window_hours' => Notifications::windowHours(),
            'dedupe' => (object) Notifications::dedupeSettings(),
            'defaults' => ['window_hours' => Notifications::DEFAULT_WINDOW_HOURS, 'dedupe' => Notifications::DEFAULT_DEDUPE],
            'types' => Notifications::types(),
            'guest_stopped_alerts' => GuestAlerts::mode(),
            'guest_stopped_modes' => GuestAlerts::MODES,
        ]);
    }

    private static function guard(string $action = 'read'): void
    {
        Auth::requireAuth();
        if (Scope::isClient()) {
            Http::error('Access denied', 403);
        }
        Acl::require('alerts', $action);
    }

    private static function groupId(string $id): int
    {
        if (!Notifications::hasGroup((int) $id)) {
            Http::error('Notification group not found', 404);
        }
        return (int) $id;
    }

    private static function itemId(string $id): int
    {
        if (!Scoped::exists('notifications', (int) $id)) {
            Http::error('Notification not found', 404);
        }
        return (int) $id;
    }
}
