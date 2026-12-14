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
        if ($userId !== null && $userId === Auth::id() && Auth::isSuperAdmin() && Tenant::idOrNull() !== null && Tenant::idOrNull() !== Auth::homeTenantId()) {
            if (is_array($details)) {
                $details['super_admin'] = true;
            } elseif ($details === '' || $details === null) {
                $details = ['super_admin' => true];
            }
        }
        try {
            Database::run(
                'INSERT INTO audit_log (tenant_id, user_id, username, action, target, details) VALUES (@tenant, ?, ?, ?, ?, ?)',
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
                'INSERT INTO ip_history (tenant_id, ip_id, old_status, new_status, old_os, new_os, changed_by, details)
                 VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?)',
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
        ?string $groupKey = null,
        ?string $subject = null,
        ?string $state = null,
        ?string $guest = null,
        ?string $guestPower = null
    ): void {
        try {
            Notifications::create($type, $title, $message, $severity, $targetUrl, $groupKey, $subject, $state, null, $guest, $guestPower);
        } catch (\Throwable $e) {
            error_log('[Notification] Failed to create: ' . $e->getMessage());
        }
    }
}
