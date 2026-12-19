<?php

declare(strict_types=1);

namespace App\Support;

/** Install-wide settings in the `settings` table: the box's own limits, never a tenant's. */
final class SystemSettings
{
    public const DEFAULTS = [
        'max_concurrent_scans' => '3',
        'scan_timeout' => '30',
    ];

    /**
     * System keys that are not seeded: the code falls back to the value here, and a row in
     * `settings` overrides it. max_foreign_running caps how many other tenants' assignments one
     * shared scanner node runs at once; the virtualizor_* keys tune the Virtualizor Admin API
     * client for every tenant's servers; the smtp_* keys are the install-wide mail relay
     * (App\Mail\SmtpConfig, edited under System settings > Main SMTP, password sealed; each tenant may add its own as tenant_smtp_* keys).
     */
    public const UNSEEDED = [
        'max_foreign_running' => '2',
        'virtualizor_verify_tls' => 'true',
        'virtualizor_vps_act' => 'managevps',
        'virtualizor_page_size' => '50',
        'virtualizor_max_pages' => '100',
        ...\App\Mail\SmtpConfig::KEYS,
    ];

    /**
     * Former system keys that nothing reads any more. An old row stays in `settings`, inert: an
     * install that already has tenants never moves it into a tenant (where a tenant key of the same
     * name now lives). Only a schema version 1 upgrade still moves it, with every other setting.
     */
    public const RETIRED = ['ping_monitor_interval'];

    public static function isSystem(string $key): bool
    {
        return array_key_exists($key, self::DEFAULTS) || array_key_exists($key, self::UNSEEDED);
    }

    /** @return list<string> every declared system key, seeded or not */
    public static function keys(): array
    {
        return [...array_keys(self::DEFAULTS), ...array_keys(self::UNSEEDED)];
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
        return $value === null ? ($default ?? self::UNSEEDED[$key] ?? null) : (string) $value;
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
