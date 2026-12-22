<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Failed sign-in attempts per bucket, in the global auth_throttle table. A bucket is a kind and a
 * value (a username and client address, a user id, a client address), stored only as SHA-256 of
 * "kind:value". A locking bucket that reaches its limit inside the window is locked for the rest
 * of the lockout. A soft bucket never locks: reaching its limit is only a signal (audited, and
 * further failures are answered after SOFT_DELAY_MS), so a username alone can never be locked out
 * by someone at another address. A success clears the user buckets, never the address ones.
 */
final class Throttle
{
    /** kind => [max failures, window and lockout seconds, locks] */
    public const LIMITS = [
        'login-user-ip'   => [5, 900, true],
        'login-ip'        => [30, 900, true],
        'login-user'      => [10, 900, false],
        '2fa-user-ip'     => [5, 900, true],
        '2fa-ip'          => [20, 900, true],
        '2fa-user'        => [10, 900, false],
        '2fa-user-ceiling' => [50, 900, true],
        'passkey-user-ip' => [5, 900, true],
        'passkey-ip'      => [20, 900, true],
        'passkey-user'    => [10, 900, false],
        'hv-action-user'  => [20, 60, true],
        'hv-action-guest' => [1, 10, true],
        'hv-test-user'    => [20, 300, true],
        'hv-stats-user'   => [30, 60, true],
        'hv-check-user'   => [30, 60, true],
        'mail-test-user'  => [5, 900, true],
        'notify-test-user' => [10, 900, true],
        'email-code-user' => [5, 900, true],
        'email-code-ip'   => [20, 900, true],
        'email-verify-user' => [5, 3600, true],
        'email-verify-ip' => [20, 900, true],
        'email-verify-tenant' => [30, 3600, true],
        'email-verify-address' => [3, 3600, true],
        'smtp-tenant-fail' => [10, 900, true],
        'sso-ip'          => [20, 900, true],
        'sso-state-ip'    => [10, 900, false],
        'sso-start-ip'    => [300, 900, true],
        'sso-test-user'   => [20, 300, true],
    ];

    /** Delay before answering a failure once a soft bucket has reached its limit. */
    public const SOFT_DELAY_MS = 1000;

    /**
     * The client a per-address bucket counts: an IPv4 address as it is, an IPv6 address as its /64
     * (the smallest network one subscriber normally gets, so rotating addresses inside it changes
     * nothing), an IPv4-mapped IPv6 address as its IPv4 address. Anything else as it is.
     */
    public static function address(string $ip): string
    {
        $bin = @inet_pton(trim($ip, '[]'));
        if ($bin === false || strlen($bin) !== 16) {
            return $ip;
        }
        if (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($bin, 12));
        }
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /** The value of a per-user-and-address bucket. */
    public static function pair(string $user, string $ip): string
    {
        return $user . "\n" . $ip;
    }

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

    /**
     * Records one failure. Returns true when this failure took the bucket to its limit: a locking
     * bucket is then locked, a soft one has just started signalling.
     */
    public static function fail(string $kind, string $value): bool
    {
        [$max, $window, $locks] = self::LIMITS[$kind];
        $bucket = self::bucket($kind, $value);
        return Tenant::system(static function () use ($kind, $bucket, $max, $window, $locks): bool {
            Database::run(
                'INSERT INTO auth_throttle (bucket, kind, failures, window_start) VALUES (?, ?, 1, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE
                    failures = IF(window_start < UTC_TIMESTAMP() - INTERVAL ? SECOND, 1, failures + 1),
                    window_start = IF(window_start < UTC_TIMESTAMP() - INTERVAL ? SECOND, UTC_TIMESTAMP(), window_start)',
                [$bucket, $kind, $window, $window]
            );
            if ($locks) {
                $reached = Database::run(
                    'UPDATE auth_throttle SET locked_until = UTC_TIMESTAMP() + INTERVAL ? SECOND
                     WHERE bucket = ? AND failures >= ? AND (locked_until IS NULL OR locked_until <= UTC_TIMESTAMP())',
                    [$window, $bucket, $max]
                )->changes > 0;
            } else {
                $reached = (int) Database::scalar('SELECT failures FROM auth_throttle WHERE bucket = ?', [$bucket]) === $max;
            }
            if (random_int(1, 50) === 1) {
                Database::run('DELETE FROM auth_throttle WHERE window_start < UTC_TIMESTAMP() - INTERVAL 1 DAY AND (locked_until IS NULL OR locked_until < UTC_TIMESTAMP())');
            }
            return $reached;
        });
    }

    /** Whether a soft bucket has reached its limit inside the current window. */
    public static function signalling(string $kind, string $value): bool
    {
        [$max, $window] = self::LIMITS[$kind];
        $failures = Tenant::system(static fn () => Database::scalar(
            'SELECT failures FROM auth_throttle WHERE bucket = ? AND window_start >= UTC_TIMESTAMP() - INTERVAL ? SECOND',
            [self::bucket($kind, $value), $window]
        ));
        return $failures !== null && (int) $failures >= $max;
    }

    /** Slows the answer to a failure while $kind/$value is signalling. */
    public static function softDelay(string $kind, string $value): void
    {
        if (self::signalling($kind, $value)) {
            usleep(self::SOFT_DELAY_MS * 1000);
        }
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
