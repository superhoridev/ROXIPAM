<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The register of signed-in browser sessions (user_sessions). PHP stores the session; its row here
 * makes it visible and revocable. A session holds a random key ($_SESSION['session_key']) and the
 * row its SHA-256, so neither the list nor the table can be used to take a session over.
 *
 * alive() runs on every request: a missing or revoked row ends the session there and then. Rows live
 * in the user's home tenant, so every method takes the user's id and tenant.
 *
 * A session signed in before this register existed is entered at its next request, under a key
 * derived from its PHP session id (the console relay reads such a session without writing to it, and
 * must arrive at the same row), unless the user's sessions were revoked since its sign-in.
 */
final class Sessions
{
    private const TOUCH_SECONDS = 60;

    /** Registers the session being signed in and ends the one this browser had before, if any. */
    public static function start(int $userId, int $tenantId, string $method): void
    {
        self::endCurrent();
        $key = bin2hex(random_bytes(32));
        $_SESSION['session_key'] = $key;
        Tenant::run($tenantId, static function () use ($userId, $key, $method): void {
            Database::run(
                'DELETE FROM user_sessions WHERE user_id = ? AND tenant_id = @tenant AND created_at < UTC_TIMESTAMP() - INTERVAL ? SECOND',
                [$userId, Auth::sessionLifetime() + 86400]
            );
            self::insert($userId, $key, $method, time());
        });
    }

    private static function insert(int $userId, string $key, string $method, int $since): void
    {
        Database::run(
            'INSERT IGNORE INTO user_sessions (tenant_id, user_id, key_hash, method, ip, user_agent, created_at) VALUES (@tenant, ?, ?, ?, ?, ?, ?)',
            [$userId, hash('sha256', $key), substr($method, 0, 32), Http::ip(), self::userAgent(), gmdate('Y-m-d H:i:s', $since)]
        );
    }

    /**
     * Whether the current session of $user (a users row with sessions_revoked_at) may go on, noting
     * where and when it was last seen (at most once a minute).
     */
    public static function alive(array $user): bool
    {
        $userId = (int) $user['id'];
        $tenantId = (int) $user['tenant_id'];
        $key = $_SESSION['session_key'] ?? null;
        if (!is_string($key)) {
            $since = (int) ($_SESSION['auth_at'] ?? 0);
            if ($user['sessions_revoked_at'] !== null && $since <= (int) strtotime($user['sessions_revoked_at'] . ' UTC')) {
                return false;
            }
            $key = 'before-register:' . session_id();
            $_SESSION['session_key'] = $key;
            Tenant::run($tenantId, static fn () => self::insert($userId, $key, 'unknown', $since));
        }
        return Tenant::run($tenantId, static function () use ($userId, $key): bool {
            $row = Database::get(
                'SELECT id, revoked_at, TIMESTAMPDIFF(SECOND, last_seen_at, UTC_TIMESTAMP()) AS idle FROM user_sessions WHERE key_hash = ? AND user_id = ? AND tenant_id = @tenant',
                [hash('sha256', $key), $userId]
            );
            if ($row === null || $row['revoked_at'] !== null) {
                return false;
            }
            if ((int) $row['idle'] >= self::TOUCH_SECONDS) {
                Database::run('UPDATE user_sessions SET last_seen_at = UTC_TIMESTAMP(), ip = ?, user_agent = ? WHERE id = ? AND tenant_id = @tenant', [Http::ip(), self::userAgent(), $row['id']]);
            }
            return true;
        });
    }

    /** Signing out: the current session's row is revoked with it. */
    public static function endCurrent(): void
    {
        $key = $_SESSION['session_key'] ?? null;
        unset($_SESSION['session_key']);
        if (is_string($key)) {
            Tenant::system(static fn () => Database::run('UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE key_hash = ? AND revoked_at IS NULL', [hash('sha256', $key)]));
        }
    }

    /**
     * The user's live sessions, the most recently seen first.
     *
     * @return list<array<string, mixed>>
     */
    public static function all(int $userId, int $tenantId): array
    {
        $lifetime = SignInPolicy::sessionLifetime(SignInPolicy::of($tenantId));
        $current = self::currentHash();
        return array_map(static fn (array $s): array => [
            'id' => (int) $s['id'],
            'device' => self::device((string) $s['user_agent']),
            'user_agent' => $s['user_agent'],
            'ip' => $s['ip'],
            'method' => $s['method'],
            'created_at' => $s['created_at'],
            'last_seen_at' => $s['last_seen_at'],
            'expires_at' => gmdate('Y-m-d H:i:s', (int) strtotime($s['created_at'] . ' UTC') + $lifetime),
            'current' => $current !== null && hash_equals((string) $s['key_hash'], $current),
        ], Tenant::run($tenantId, static fn () => Database::all(
            'SELECT id, key_hash, method, ip, user_agent, created_at, last_seen_at FROM user_sessions
             WHERE user_id = ? AND tenant_id = @tenant AND revoked_at IS NULL AND created_at > UTC_TIMESTAMP() - INTERVAL ? SECOND
             ORDER BY last_seen_at DESC, id DESC',
            [$userId, $lifetime]
        )));
    }

    /** Ends one live session of the user. Returns it as all() describes it, or null when there is none. */
    public static function revoke(int $userId, int $tenantId, int $id): ?array
    {
        foreach (self::all($userId, $tenantId) as $s) {
            if ($s['id'] === $id) {
                Tenant::run($tenantId, static fn () => Database::run('UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE id = ? AND user_id = ? AND tenant_id = @tenant', [$id, $userId]));
                return $s;
            }
        }
        return null;
    }

    /** Ends every session of the user, except the current one (which may be theirs). Returns how many were live. */
    public static function revokeOthers(int $userId, int $tenantId): int
    {
        $live = count(array_filter(self::all($userId, $tenantId), static fn (array $s): bool => !$s['current']));
        Tenant::run($tenantId, static function () use ($userId): void {
            Database::run('UPDATE users SET sessions_revoked_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$userId]);
            Database::run(
                'UPDATE user_sessions SET revoked_at = UTC_TIMESTAMP() WHERE user_id = ? AND tenant_id = @tenant AND revoked_at IS NULL AND key_hash <> ?',
                [$userId, self::currentHash() ?? '']
            );
        });
        return $live;
    }

    private static function currentHash(): ?string
    {
        $key = $_SESSION['session_key'] ?? null;
        return is_string($key) && !Auth::viaApiKey() ? hash('sha256', $key) : null;
    }

    private static function userAgent(): string
    {
        $ua = Utf8::scrub((string) Http::header('User-Agent'));
        return mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $ua)), 0, 255);
    }

    /** "Chrome on Windows": a short name for a User-Agent, from fixed words only. */
    public static function device(string $ua): string
    {
        $first = static function (array $names) use ($ua): ?string {
            foreach ($names as $pattern => $name) {
                if (preg_match($pattern, $ua) === 1) {
                    return $name;
                }
            }
            return null;
        };
        $browser = $first(['~Edg(e|A|iOS)?/~' => 'Edge', '~OPR/|Opera~' => 'Opera', '~SamsungBrowser/~' => 'Samsung Internet', '~Firefox/|FxiOS/~' => 'Firefox',
            '~Chrome/|CriOS/~' => 'Chrome', '~Safari/~' => 'Safari', '~curl/~i' => 'curl']);
        $os = $first(['~iPhone~' => 'iPhone', '~iPad~' => 'iPad', '~Android~' => 'Android', '~Windows~' => 'Windows', '~CrOS~' => 'ChromeOS',
            '~Mac OS X|Macintosh~' => 'macOS', '~Linux~' => 'Linux']);
        return $browser !== null && $os !== null ? "{$browser} on {$os}" : ($browser ?? $os ?? 'Unknown device');
    }
}
