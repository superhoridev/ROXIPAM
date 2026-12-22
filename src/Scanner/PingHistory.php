<?php

declare(strict_types=1);

namespace App\Scanner;

use App\Support\Database;
use App\Support\Settings;

/**
 * Ping history retention for the current tenant. The worker prunes each active tenant on its own
 * schedule when automatic pruning is on; the manual prune button runs the same limits immediately.
 * Rows older than keep_days go first, then (when max_rows is above zero) the oldest rows beyond the
 * newest max_rows rows. Only rows of the current tenant are touched.
 */
final class PingHistory
{
    public const SETTING_ENABLED = 'ping_history_prune_enabled';
    public const SETTING_KEEP_DAYS = 'ping_history_keep_days';
    public const SETTING_MAX_ROWS = 'ping_history_max_rows';
    public const DEFAULT_KEEP_DAYS = 30;
    public const MIN_KEEP_DAYS = 1;
    public const MAX_KEEP_DAYS = 3650;
    public const DEFAULT_MAX_ROWS = 0;
    public const MAX_ROWS = 10_000_000;
    public const SWEEP_EVERY = 300;

    /** A submitted keep-days value in whole days within the bounds, or null when it is anything else. */
    public static function keepDays(mixed $value): ?int
    {
        return self::bounded($value, self::MIN_KEEP_DAYS, self::MAX_KEEP_DAYS);
    }

    /** A submitted max-rows value: 0 (no limit) to MAX_ROWS whole rows, or null. */
    public static function maxRows(mixed $value): ?int
    {
        return self::bounded($value, 0, self::MAX_ROWS);
    }

    private static function bounded(mixed $value, int $min, int $max): ?int
    {
        if (is_bool($value) || (!is_int($value) && !is_string($value))) {
            return null;
        }
        $n = filter_var($value, FILTER_VALIDATE_INT);
        return $n !== false && $n >= $min && $n <= $max ? $n : null;
    }

    public static function enabled(?string $stored): bool
    {
        return $stored === null || $stored === 'true' || $stored === '1';
    }

    public static function effectiveKeepDays(?string $stored): int
    {
        return $stored === null ? self::DEFAULT_KEEP_DAYS : (self::keepDays($stored) ?? self::DEFAULT_KEEP_DAYS);
    }

    public static function effectiveMaxRows(?string $stored): int
    {
        return $stored === null ? self::DEFAULT_MAX_ROWS : (self::maxRows($stored) ?? self::DEFAULT_MAX_ROWS);
    }

    /**
     * The retention settings from a Settings::all() map (or the current tenant's when omitted).
     *
     * @return array{enabled: bool, keep_days: int, max_rows: int}
     */
    public static function fromSettings(?array $settings = null): array
    {
        $settings ??= Settings::all();
        return [
            'enabled' => array_key_exists(self::SETTING_ENABLED, $settings)
                ? self::enabled((string) $settings[self::SETTING_ENABLED])
                : true,
            'keep_days' => self::effectiveKeepDays(isset($settings[self::SETTING_KEEP_DAYS]) ? (string) $settings[self::SETTING_KEEP_DAYS] : null),
            'max_rows' => self::effectiveMaxRows(isset($settings[self::SETTING_MAX_ROWS]) ? (string) $settings[self::SETTING_MAX_ROWS] : null),
        ];
    }

    /** @return array{enabled: bool, keep_days: int, max_rows: int} */
    public static function current(): array
    {
        return self::fromSettings();
    }

    /**
     * Prune the current tenant's ping history: rows checked before the keep-days cutoff, then the
     * oldest rows beyond the max-rows cap. Returns what was removed and what remains.
     *
     * @return array{deleted: int, deleted_by_age: int, deleted_by_max_rows: int, remaining: int, keep_days: int, max_rows: int, cutoff: string, oldest_at: ?string, newest_at: ?string}
     */
    public static function prune(int $keepDays, int $maxRows, ?int $now = null): array
    {
        $now ??= time();
        $cutoff = gmdate('Y-m-d H:i:s', $now - $keepDays * 86400);
        return Database::transaction(static function () use ($keepDays, $maxRows, $cutoff): array {
            $byAge = Database::run(
                'DELETE FROM ping_history WHERE tenant_id = @tenant AND checked_at < ?',
                [$cutoff]
            )->changes;
            $byRows = 0;
            if ($maxRows > 0) {
                $threshold = Database::get(
                    'SELECT id, checked_at FROM ping_history WHERE tenant_id = @tenant ORDER BY checked_at DESC, id DESC LIMIT 1 OFFSET ?',
                    [$maxRows - 1]
                );
                if ($threshold !== null) {
                    $byRows = Database::run(
                        'DELETE FROM ping_history WHERE tenant_id = @tenant AND (checked_at < ? OR (checked_at = ? AND id < ?))',
                        [$threshold['checked_at'], $threshold['checked_at'], (int) $threshold['id']]
                    )->changes;
                }
            }
            $summary = Database::get(
                'SELECT COUNT(*) AS remaining, MIN(checked_at) AS oldest_at, MAX(checked_at) AS newest_at FROM ping_history WHERE tenant_id = @tenant'
            );
            return [
                'deleted' => $byAge + $byRows,
                'deleted_by_age' => $byAge,
                'deleted_by_max_rows' => $byRows,
                'remaining' => (int) ($summary['remaining'] ?? 0),
                'keep_days' => $keepDays,
                'max_rows' => $maxRows,
                'cutoff' => $cutoff,
                'oldest_at' => $summary['oldest_at'] ?? null,
                'newest_at' => $summary['newest_at'] ?? null,
            ];
        });
    }
}
