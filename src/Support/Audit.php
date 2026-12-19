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
        $details = is_array($details) || is_object($details)
            ? (string) json_encode($details, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)
            : (string) ($details ?? '');
        // Clamp every value to its column so a long name or target can never make the row fail
        // while the action it records succeeds.
        $row = [
            $userId,
            self::clamp($username ?: 'system', 191),
            self::clamp($action, 128),
            self::clamp($target, 255),
            strlen($details) > 65535 ? mb_strcut($details, 0, 65535 - 3) . '...' : $details,
        ];
        try {
            Database::run('INSERT INTO audit_log (tenant_id, user_id, username, action, target, details) VALUES (@tenant, ?, ?, ?, ?, ?)', $row);
        } catch (\Throwable $e) {
            error_log('[Audit] Failed to log: ' . $e->getMessage());
            self::reportFailure($row[2], $row[1]);
        }
    }

    private static function clamp(string $value, int $chars): string
    {
        return mb_strlen($value) > $chars ? mb_substr($value, 0, $chars - 1) . '…' : $value;
    }

    /**
     * A lost audit row must not stay a line in the PHP log only: the tenant's admins get a danger
     * notification (one group, so repeated failures fold into it) pointing at the server log.
     */
    private static function reportFailure(string $action, string $username): void
    {
        if (Tenant::idOrNull() === null) {
            return;
        }
        self::notify(
            'audit',
            'Audit record not saved',
            "The audit record for {$action} by {$username} could not be written, although the action itself went through. The reason is in the server's PHP error log ([Audit] Failed to log).",
            'danger',
            '/audit',
            'audit:write-failed'
        );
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
