<?php

declare(strict_types=1);

namespace App\Support;

/** The current tenant's settings (tenant_settings for @tenant). Install-wide keys live in SystemSettings. */
final class Settings
{
    public const TENANT_DEFAULTS = [
        'default_scan_type' => 'standard',
        'timezone' => 'UTC',
        'date_format' => 'YYYY-MM-DD HH:mm',
        'auto_scan_enabled' => 'false',
        'auto_scan_interval' => 'disabled',
        'auto_scan_time' => '03:00',
        'theme' => 'dark',
        'alert_subnet_threshold' => '80',
        'alert_offline_critical' => 'true',
        'discord_webhook' => '',
        'ping_monitor_enabled' => 'false',
        'ripe_atlas_enabled' => 'false',
        'ripe_atlas_api_key' => '',
        'ripe_atlas_probe_count' => '5',
        'ripe_atlas_min_confirm' => '3',
        'ripe_atlas_use_for_ambiguous' => 'true',
        'scanner_consensus' => 'majority',
    ];

    public static function all(): array
    {
        $out = [];
        foreach (Database::all('SELECT `key`, value FROM tenant_settings WHERE tenant_id = @tenant') as $row) {
            $out[$row['key']] = $row['value'];
        }
        return $out;
    }

    public static function get(string $key, ?string $default = null): ?string
    {
        $value = Database::scalar('SELECT value FROM tenant_settings WHERE tenant_id = @tenant AND `key` = ?', [$key]);
        return $value === null ? $default : (string) $value;
    }

    public static function set(string $key, string $value): void
    {
        Database::run(
            'INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (@tenant, ?, ?)
             ON DUPLICATE KEY UPDATE value = VALUES(value)',
            [$key, $value]
        );
    }

    public static function delete(string $key): void
    {
        Database::run('DELETE FROM tenant_settings WHERE tenant_id = @tenant AND `key` = ?', [$key]);
    }

    public static function bool(string $key, bool $default = false): bool
    {
        $value = self::get($key);
        if ($value === null) {
            return $default;
        }
        return $value === 'true' || $value === '1';
    }
}
