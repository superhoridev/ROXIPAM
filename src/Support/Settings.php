<?php

namespace App\Support;

final class Settings
{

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

    public static function bool(string $key, bool $default = false): bool
    {
        $value = self::get($key);
        if ($value === null) {
            return $default;
        }
        return $value === 'true' || $value === '1';
    }
}
