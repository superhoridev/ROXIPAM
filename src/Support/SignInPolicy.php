<?php

declare(strict_types=1);

namespace App\Support;

use App\Mail\SmtpConfig;

/**
 * A tenant's sign-in policy: who must use two-factor sign-in, and how long a session lasts.
 *
 *   require_2fa               'off' (default), 'admins' (the admin role and super-admins of this
 *                             tenant) or 'all' (every role, custom ones included);
 *   require_2fa_clients       with 'all': whether client accounts count too (default true);
 *   require_2fa_email         whether emailed sign-in codes satisfy it (default true);
 *   require_2fa_grace_days    days an account without a second step may still sign in, counted from
 *                             when the policy started to cover its role or the account was created,
 *                             whichever is later (default 0: at once);
 *   require_2fa_since         when the policy was last tightened (unix time, set by save());
 *   session_lifetime_hours    0 for the server's SESSION_LIFETIME, else a shorter limit.
 *
 * It applies to browser sessions, by the user's home tenant, on every request (Auth decides with
 * state()). A second step is an authenticator app, a passkey or (when allowed) emailed codes. A
 * session counts as two-factor when it was opened with one, or set one up. API keys are not covered.
 * Single sign-on is one step, like a password. A provider set to ask for a second step
 * (oidc_providers.require_2fa) covers everyone who signs in through it, whatever the mode, at once.
 */
final class SignInPolicy
{
    public const MODES = ['off', 'admins', 'all'];
    public const MAX_GRACE_DAYS = 30;
    public const KEYS = ['require_2fa', 'require_2fa_clients', 'require_2fa_email', 'require_2fa_grace_days', 'require_2fa_since', 'session_lifetime_hours'];

    /** @return array{require_2fa: string, clients: bool, email: bool, grace_days: int, since: int, session_hours: int} */
    public static function of(int $tenantId): array
    {
        $keys = self::KEYS;
        $s = array_column(Tenant::run($tenantId, static fn () => Database::all(
            'SELECT `key`, value FROM tenant_settings WHERE tenant_id = @tenant AND `key` IN (' . implode(',', array_fill(0, count($keys), '?')) . ')',
            $keys
        )), 'value', 'key');
        $mode = (string) ($s['require_2fa'] ?? 'off');
        return [
            'require_2fa' => in_array($mode, self::MODES, true) ? $mode : 'off',
            'clients' => ($s['require_2fa_clients'] ?? 'true') !== 'false',
            'email' => ($s['require_2fa_email'] ?? 'true') !== 'false',
            'grace_days' => max(0, min(self::MAX_GRACE_DAYS, (int) ($s['require_2fa_grace_days'] ?? 0))),
            'since' => (int) ($s['require_2fa_since'] ?? 0),
            'session_hours' => max(0, (int) ($s['session_lifetime_hours'] ?? 0)),
        ];
    }

    /** Seconds a session of a user under policy $p lasts: the server's limit, or the tenant's shorter one. */
    public static function sessionLifetime(array $p): int
    {
        $server = Auth::sessionLifetime();
        return $p['session_hours'] > 0 ? min($server, $p['session_hours'] * 3600) : $server;
    }

    /** Whether policy $p asks two-factor sign-in of an account with this role. */
    public static function covers(array $p, string $role, bool $superAdmin): bool
    {
        return match ($p['require_2fa']) {
            'admins' => $superAdmin || $role === 'admin',
            'all' => $superAdmin || $role !== 'client' || $p['clients'],
            default => false,
        };
    }

    /**
     * What the policy asks of a session of $user (a users row) now:
     *   'ok'      nothing: not covered, or a second step is set up and this session used it;
     *   'grace'   no second step yet, still allowed until 'deadline';
     *   'setup'   no second step and no grace left: set one up before anything else;
     *   'verify'  a second step is set up but this session did not use it: sign in again with it.
     * $forced: the session was opened through a provider that asks for a second step.
     *
     * @return array{status: string, required: bool, deadline: ?int}
     */
    public static function state(array $user, bool $twoFactorSession, ?array $policy = null, bool $forced = false): array
    {
        $tenantId = (int) $user['tenant_id'];
        $p = $policy ?? self::of($tenantId);
        if (!$forced && !self::covers($p, (string) $user['role'], (int) ($user['is_super_admin'] ?? 0) === 1)) {
            return ['status' => 'ok', 'required' => false, 'deadline' => null];
        }
        $has = self::hasFactor((int) $user['id'], $tenantId, $p);
        $deadline = max($p['since'], (int) strtotime(($user['created_at'] ?? '1970-01-01 00:00:00') . ' UTC')) + $p['grace_days'] * 86400;
        $status = match (true) {
            $has && $twoFactorSession => 'ok',
            !$has && !$forced && $p['grace_days'] > 0 && $deadline > time() => 'grace',
            $has => 'verify',
            default => 'setup',
        };
        return ['status' => $status, 'required' => true, 'deadline' => $status === 'grace' ? $deadline : null];
    }

    /** Whether the user has a second step that satisfies policy $p. */
    public static function hasFactor(int $userId, int $tenantId, array $p): bool
    {
        $f = TwoFactor::status($userId, $tenantId);
        return $f['totp'] || $f['passkeys'] > 0 || ($p['email'] && EmailTwoFactor::active($userId, $tenantId));
    }

    /**
     * The current tenant's policy for Settings, with how many accounts of each kind have no second
     * step yet and the server's session limit.
     */
    public static function forApi(): array
    {
        $p = self::of(Tenant::id());
        $kinds = ['admins' => ['total' => 0, 'missing' => 0], 'members' => ['total' => 0, 'missing' => 0], 'clients' => ['total' => 0, 'missing' => 0]];
        foreach (self::accounts($p) as $u) {
            $kind = $u['role'] === 'admin' || $u['is_super_admin'] ? 'admins' : ($u['role'] === 'client' ? 'clients' : 'members');
            $kinds[$kind]['total']++;
            $kinds[$kind]['missing'] += $u['has_factor'] ? 0 : 1;
        }
        return [
            'require_2fa' => $p['require_2fa'],
            'require_2fa_clients' => $p['clients'],
            'require_2fa_email' => $p['email'],
            'require_2fa_grace_days' => $p['grace_days'],
            'session_lifetime_hours' => $p['session_hours'],
            'max_session_lifetime_hours' => intdiv(Auth::sessionLifetime(), 3600),
            'max_grace_days' => self::MAX_GRACE_DAYS,
            'since' => $p['require_2fa'] !== 'off' && $p['since'] > 0 ? gmdate('Y-m-d H:i:s', $p['since']) : null,
            'mail_ready' => SmtpConfig::ready(Tenant::id()),
            'accounts' => $kinds,
        ];
    }

    /** @return array<int, array{role: string, is_super_admin: bool, has_factor: bool}> the current tenant's users by id */
    public static function accounts(array $p): array
    {
        $out = [];
        foreach (Database::all(
            'SELECT u.id, u.role, u.is_super_admin, u.email_2fa, u.email_verified_at, (t.enabled_at IS NOT NULL) AS totp, COUNT(w.id) AS passkeys
             FROM users u
             LEFT JOIN user_totp t ON t.user_id = u.id AND t.tenant_id = u.tenant_id
             LEFT JOIN webauthn_credentials w ON w.user_id = u.id AND w.tenant_id = u.tenant_id
             WHERE u.tenant_id = @tenant
             GROUP BY u.id, u.role, u.is_super_admin, u.email_2fa, u.email_verified_at, t.enabled_at'
        ) as $u) {
            $out[(int) $u['id']] = [
                'role' => (string) $u['role'],
                'is_super_admin' => (int) $u['is_super_admin'] === 1,
                'has_factor' => (int) $u['totp'] === 1 || (int) $u['passkeys'] > 0
                    || ($p['email'] && (int) $u['email_2fa'] === 1 && $u['email_verified_at'] !== null),
            ];
        }
        return $out;
    }

    /**
     * Validates and stores the given keys of the current tenant's policy; the others stay. The grace
     * period starts again when the policy covers accounts it did not cover before.
     *
     * @param array<string, mixed> $in
     * @return array<string, array{from: mixed, to: mixed}>|string what changed, or why nothing was saved
     */
    public static function save(array $in): array|string
    {
        $p = self::of(Tenant::id());
        $before = ['require_2fa' => $p['require_2fa'], 'require_2fa_clients' => $p['clients'], 'require_2fa_email' => $p['email'],
            'require_2fa_grace_days' => $p['grace_days'], 'session_lifetime_hours' => $p['session_hours']];
        $after = $before;
        if (array_key_exists('require_2fa', $in)) {
            if (!in_array($in['require_2fa'], self::MODES, true)) {
                return 'require_2fa must be one of: ' . implode(', ', self::MODES);
            }
            $after['require_2fa'] = $in['require_2fa'];
        }
        foreach (['require_2fa_clients', 'require_2fa_email'] as $key) {
            if (array_key_exists($key, $in)) {
                if (!is_bool($in[$key])) {
                    return "{$key} must be true or false";
                }
                $after[$key] = $in[$key];
            }
        }
        $limits = ['require_2fa_grace_days' => self::MAX_GRACE_DAYS, 'session_lifetime_hours' => intdiv(Auth::sessionLifetime(), 3600)];
        foreach ($limits as $key => $max) {
            if (array_key_exists($key, $in)) {
                $n = is_int($in[$key]) || is_string($in[$key]) ? filter_var($in[$key], FILTER_VALIDATE_INT) : false;
                if ($n === false || $n < 0 || $n > $max) {
                    return "{$key} must be a whole number from 0 to {$max}";
                }
                $after[$key] = $n;
            }
        }
        if ($after['require_2fa'] !== 'off' && !AppKey::available()) {
            return 'Two-factor sign-in cannot be required yet: the server has no APP_KEY, so nobody could set up an authenticator app. Ask the administrator to run database/migrate.php.';
        }
        $changed = [];
        foreach ($after as $key => $value) {
            if ($value !== $before[$key]) {
                $changed[$key] = ['from' => $before[$key], 'to' => $value];
            }
        }
        $rank = static fn (array $s): int => ['off' => 0, 'admins' => 1, 'all' => $s['require_2fa_clients'] ? 3 : 2][$s['require_2fa']];
        Database::transaction(static function () use ($changed, $after, $before, $rank): void {
            foreach ($changed as $key => $c) {
                Settings::set($key, is_bool($c['to']) ? ($c['to'] ? 'true' : 'false') : (string) $c['to']);
            }
            if ($rank($after) > $rank($before)) {
                Settings::set('require_2fa_since', (string) time());
            }
        });
        return $changed;
    }
}
