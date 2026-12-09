<?php

namespace App\Support;

final class Audit
{

    public static function log(
        ?int $userId,
        ?string $username,
        string $action,
        string $target = '',
        mixed $details = ''
    ): void {
        try {
            Database::run(
                'INSERT INTO audit_log (user_id, username, action, target, details) VALUES (?, ?, ?, ?, ?)',
                [
                    $userId,
                    $username ?: 'system',
                    $action,
                    $target,
                    is_array($details) || is_object($details)
                        ? json_encode($details, JSON_UNESCAPED_SLASHES)
                        : (string) ($details ?? ''),
                ]
            );
        } catch (\Throwable $e) {
            error_log('[Audit] Failed to log: ' . $e->getMessage());
        }
    }

    public static function logIpChange(
        int $ipId,
        ?string $oldStatus,
        string $newStatus,
        ?string $oldOs = null,
        ?string $newOs = null,
        string $changedBy = 'system',
        string $details = ''
    ): void {
        try {
            Database::run(
                'INSERT INTO ip_history (ip_id, old_status, new_status, old_os, new_os, changed_by, details)
                 VALUES (?, ?, ?, ?, ?, ?, ?)',
                [$ipId, $oldStatus, $newStatus, $oldOs, $newOs, $changedBy ?: 'system', $details]
            );
        } catch (\Throwable $e) {
            error_log('[History] Failed to log: ' . $e->getMessage());
        }
    }

    public static function notify(
        string $type,
        string $title,
        string $message = '',
        string $severity = 'info',
        string $targetUrl = '',
        ?string $groupKey = null
    ): void {
        try {
            if ($groupKey === null) {
                Database::run(
                    'INSERT INTO notifications (type, title, message, severity, target_url) VALUES (?, ?, ?, ?, ?)',
                    [$type, $title, $message, $severity, $targetUrl]
                );
            } else {
                Database::run(
                    'INSERT INTO notifications (type, title, message, severity, target_url, group_key) VALUES (?, ?, ?, ?, ?, ?)',
                    [$type, $title, $message, $severity, $targetUrl, $groupKey]
                );
            }
        } catch (\Throwable $e) {
            error_log('[Notification] Failed to create: ' . $e->getMessage());
        }
    }
}
