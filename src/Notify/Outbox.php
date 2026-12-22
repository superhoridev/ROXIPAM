<?php

declare(strict_types=1);

namespace App\Notify;

use App\Support\Database;

/**
 * Notifications waiting to leave the app, one row per channel. Notifications::create() captures every
 * new row here (never an identical repeat folded into an existing one, nor the changes counted on a
 * flapping item), whatever its type; the Dispatcher turns waiting rows into deliveries.
 */
final class Outbox
{
    /** Rows one channel may have waiting; beyond it the oldest go (an endpoint down for days, a cap set very low). */
    public const MAX_WAITING = 2000;

    /** Never throws: a notification is kept in the app even when it cannot be queued to go out. */
    public static function capture(int $notificationId, string $type, string $title, string $message, string $severity, string $targetUrl, ?string $subject, ?string $guest): void
    {
        try {
            $cfg = DeliveryConfig::load();
            foreach (DeliveryConfig::CHANNELS as $channel) {
                if (!$cfg[$channel]['enabled'] || !DeliveryConfig::wants($cfg, $channel, $type) || !DeliveryConfig::severe($severity, $cfg[$channel]['min_severity'])) {
                    continue;
                }
                Database::run(
                    'INSERT INTO notification_outbox (tenant_id, channel, notification_id, type, severity, title, message, target_url, subject, guest_name, created_at)
                     VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())',
                    [$channel, $notificationId, $type, $severity, $title, mb_strcut($message, 0, 4000), $targetUrl, $subject, $guest]
                );
            }
        } catch (\Throwable $e) {
            error_log('[Notification delivery] Could not queue a notification: ' . $e->getMessage());
        }
    }

    /** A waiting row as deliveries carry it. */
    public static function event(array $row): array
    {
        return [
            'id' => $row['notification_id'] === null ? null : (int) $row['notification_id'],
            'type' => (string) $row['type'],
            'severity' => (string) $row['severity'],
            'title' => (string) $row['title'],
            'message' => (string) $row['message'],
            'target_url' => (string) $row['target_url'],
            'subject' => $row['subject'],
            'guest' => $row['guest_name'],
            'at' => (string) $row['created_at'],
        ];
    }

    /** Forgets everything still waiting for or being retried on a channel that was turned off. */
    public static function drop(string $channel): void
    {
        Database::run('DELETE FROM notification_outbox WHERE tenant_id = @tenant AND channel = ?', [$channel]);
        Database::run(
            "UPDATE notification_deliveries SET status = 'cancelled', payload = NULL, next_attempt_at = NULL, finished_at = UTC_TIMESTAMP(), error = 'Delivery was turned off'
             WHERE tenant_id = @tenant AND channel = ? AND status IN ('pending', 'sending')",
            [$channel]
        );
    }
}
