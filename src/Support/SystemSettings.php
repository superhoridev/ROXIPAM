<?php

declare(strict_types=1);

namespace App\Support;

/** Install-wide settings in the `settings` table: the box's own limits, never a tenant's. */
final class SystemSettings
{
    public const DEFAULTS = [
        'max_concurrent_scans' => '3',
        'scan_timeout' => '30',
        'ping_monitor_interval' => '60',
    ];

    public static function isSystem(string $key): bool
    {
        return array_key_exists($key, self::DEFAULTS);
    }

    public static function all(): array
    {
        $out = [];
        foreach (Database::all('SELECT `key`, value FROM settings') as $row) {
            $out[$row['key']] = $row['value'];
        }
        return $out;
    }

    public static function get(string $key, ?string $default = null): ?string
    {
        $value = Database::scalar('SELECT value FROM settings WHERE `key` = ?', [$key]);
        return $value === null ? $default : (string) $value;
    }

    public static function set(string $key, string $value): void
    {
        Database::run(
            'INSERT INTO settings (`key`, value) VALUES (?, ?)
             ON DUPLICATE KEY UPDATE value = VALUES(value)',
            [$key, $value]
        );
    }
}
