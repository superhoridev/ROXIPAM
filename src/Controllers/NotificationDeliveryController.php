<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Notify\DeliveryConfig;
use App\Notify\Dispatcher;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Sql;
use App\Support\Throttle;

/**
 * Settings > Notification delivery: sending this tenant's notifications by email and webhook, the
 * Send test buttons and the delivery log. Needs the tenant's Settings read or write. The webhook URL
 * and signing secret go in and never come out.
 */
final class NotificationDeliveryController
{
    private const STATUSES = ['pending', 'sending', 'sent', 'failed', 'cancelled', 'dropped'];

    /** GET /api/settings/notification-delivery */
    public function show(): void
    {
        Acl::require('settings', 'read');
        Http::json(DeliveryConfig::view(Acl::can('settings', 'write')));
    }

    /** PUT /api/settings/notification-delivery: saves the given fields; a missing one keeps its value. */
    public function save(): void
    {
        Acl::require('settings', 'write');
        try {
            $changes = DeliveryConfig::save(Http::body());
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 400);
        }
        if ($changes) {
            Audit::log(Auth::id(), Auth::username(), 'notification_delivery.update', 'Notification delivery', $changes);
        }
        Http::json(DeliveryConfig::view(true));
    }

    /**
     * POST /api/settings/notification-delivery/test {channel, to}: one message now, through the saved
     * settings, whether or not the channel is on; ten per user per 15 minutes. 409 when the webhook has
     * no URL, 502 with a readable reason when it was not accepted. Logged and audited either way.
     */
    public function test(): void
    {
        Acl::require('settings', 'write');
        $channel = Http::input('channel');
        if (!in_array($channel, DeliveryConfig::CHANNELS, true)) {
            Http::error('channel must be one of: ' . implode(', ', DeliveryConfig::CHANNELS), 400);
        }
        $to = Http::input('to', '');
        $to = is_string($to) ? trim($to) : '';
        if ($channel === 'email' && ($to === '' || strlen($to) > 191 || filter_var($to, FILTER_VALIDATE_EMAIL) === false)) {
            Http::error('Enter a valid email address to send the test to', 400);
        }
        if ($channel === 'webhook' && DeliveryConfig::url() === '') {
            Http::error('Save a webhook URL first', 409);
        }
        $uid = (string) Auth::id();
        $retry = Throttle::lockedFor('notify-test-user', $uid);
        if ($retry > 0) {
            Http::error('Too many test messages; try again in ' . Throttle::minutes($retry) . ' min.', 429);
        }
        Throttle::fail('notify-test-user', $uid);
        $r = Dispatcher::test($channel, $to, (string) Auth::username());
        $details = ['channel' => $channel, 'to' => $r['target'], 'result' => $r['ok'] ? 'sent' : 'failed'];
        if ($r['status'] !== null) {
            $details['http_status'] = $r['status'];
        }
        if (!$r['ok']) {
            $details['error'] = $r['error'];
        }
        Audit::log(Auth::id(), Auth::username(), 'notification_delivery.test', 'Notification delivery', $details);
        Http::json(['ok' => $r['ok'], 'target' => $r['target'], 'http_status' => $r['status']] + ($r['ok'] ? [] : ['error' => $r['error']]), $r['ok'] ? 200 : 502);
    }

    /** GET /api/settings/notification-delivery/log?page=&limit=&channel=&status=: newest first. */
    public function log(): void
    {
        Acl::require('settings', 'read');
        $page = Sql::page(Http::query('page'));
        $limit = Sql::limit(Http::query('limit'), 20, 100);
        $channel = Http::query('channel');
        $status = Http::query('status');
        $channel = in_array($channel, DeliveryConfig::CHANNELS, true) ? $channel : null;
        $status = in_array($status, self::STATUSES, true) ? $status : null;
        $filter = [$channel, $channel, $status, $status];
        $total = (int) Database::scalar(
            'SELECT COUNT(*) FROM notification_deliveries WHERE tenant_id = @tenant AND (? IS NULL OR channel = ?) AND (? IS NULL OR status = ?)',
            $filter,
            0
        );
        $rows = Database::all(
            'SELECT id, channel, kind, target, summary, events, types, format, status, attempts, http_status, error, next_attempt_at, created_at, finished_at
             FROM notification_deliveries WHERE tenant_id = @tenant AND (? IS NULL OR channel = ?) AND (? IS NULL OR status = ?) ORDER BY id DESC LIMIT ? OFFSET ?',
            [...$filter, $limit, ($page - 1) * $limit]
        );
        if (!Acl::can('settings', 'write')) {
            foreach ($rows as &$r) {
                $r['target'] = $r['channel'] === 'email' ? DeliveryConfig::maskAddress((string) $r['target']) : $r['target'];
                $r['error'] = $r['error'] === null ? null : 'Shown to people who may change settings';
            }
            unset($r);
        }
        $waiting = ['email' => 0, 'webhook' => 0];
        foreach (Database::all('SELECT channel, COUNT(*) AS n FROM notification_outbox WHERE tenant_id = @tenant GROUP BY channel') as $w) {
            $waiting[$w['channel']] = (int) $w['n'];
        }
        Http::json(['deliveries' => $rows, 'waiting' => $waiting, 'pagination' => ['page' => $page, 'limit' => $limit, 'total' => $total, 'totalPages' => (int) ceil($total / $limit)]]);
    }
}
