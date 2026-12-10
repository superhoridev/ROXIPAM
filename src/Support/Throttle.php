<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Failed sign-in attempts per bucket, in the global auth_throttle table. A bucket is a kind and a
 * value (a username, a user id, a client address), stored only as SHA-256 of "kind:value". When a
 * bucket reaches its limit inside the window it is locked for the rest of the lockout; a success
 * clears the user buckets, never the address ones.
 */
final class Throttle
{
    /** kind => [max failures, window and lockout seconds] */
    public const LIMITS = [
        'login-user'   => [5, 900],
        'login-ip'     => [30, 900],
        '2fa-user'     => [5, 900],
        '2fa-ip'       => [20, 900],
        'passkey-ip'   => [20, 900],
    ];

    private static function bucket(string $kind, string $value): string
    {
        return hash('sha256', $kind . ':' . strtolower($value));
    }

    /** Seconds the bucket stays locked, 0 when it is open. */
    public static function lockedFor(string $kind, string $value): int
    {
        $until = Tenant::system(static fn () => Database::scalar(
            'SELECT GREATEST(0, TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), locked_until)) FROM auth_throttle WHERE bucket = ? AND locked_until > UTC_TIMESTAMP()',
            [self::bucket($kind, $value)]
        ));
        return $until === null ? 0 : max(1, (int) $until);
    }

    /** The longest lock among $buckets ([kind, value] pairs), 0 when every one is open. */
    public static function blocked(array $buckets): int
    {
        $max = 0;
        foreach ($buckets as [$kind, $value]) {
            $max = max($max, self::lockedFor($kind, (string) $value));
        }
        return $max;
    }

    /** Records one failure; returns true when this failure locked the bucket. */
    public static function fail(string $kind, string $value): bool
    {
        [$max, $window] = self::LIMITS[$kind];
        $bucket = self::bucket($kind, $value);
        return Tenant::system(static function () use ($kind, $bucket, $max, $window): bool {
            Database::run(
                'INSERT INTO auth_throttle (bucket, kind, failures, window_start) VALUES (?, ?, 1, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE
                    failures = IF(window_start < UTC_TIMESTAMP() - INTERVAL ? SECOND, 1, failures + 1),
                    window_start = IF(window_start < UTC_TIMESTAMP() - INTERVAL ? SECOND, UTC_TIMESTAMP(), window_start)',
                [$bucket, $kind, $window, $window]
            );
            $locked = Database::run(
                'UPDATE auth_throttle SET locked_until = UTC_TIMESTAMP() + INTERVAL ? SECOND
                 WHERE bucket = ? AND failures >= ? AND (locked_until IS NULL OR locked_until <= UTC_TIMESTAMP())',
                [$window, $bucket, $max]
            )->changes > 0;
            if (random_int(1, 50) === 1) {
                Database::run('DELETE FROM auth_throttle WHERE window_start < UTC_TIMESTAMP() - INTERVAL 1 DAY AND (locked_until IS NULL OR locked_until < UTC_TIMESTAMP())');
            }
            return $locked;
        });
    }

    public static function clear(string $kind, string $value): void
    {
        Tenant::system(static fn () => Database::run('DELETE FROM auth_throttle WHERE bucket = ?', [self::bucket($kind, $value)]));
    }

    public static function minutes(int $seconds): int
    {
        return max(1, (int) ceil($seconds / 60));
    }
}
