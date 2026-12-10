<?php

declare(strict_types=1);

namespace App\Support;

/**
 * The sign-in sequence shared by /login, /admin/login, /api/auth/login and passkeys:
 *
 *   password    throttled per username and per client address, then Auth::attempt();
 *   second step when the user has TOTP on, a correct password only opens a pending sign-in
 *               ($_SESSION['mfa']: user, domain, where to go next) that lasts PENDING_TTL seconds
 *               on the same domain; a TOTP code or a recovery code completes it;
 *   complete    a new session id and the session user (Auth::login), last_login_at, audit.
 *
 * A passkey completes the sign-in directly: it is both factors.
 */
final class Login
{
    public const PENDING_TTL = 300;

    /**
     * Checks a username and password with throttling. Returns ['status' => 'ok', 'user' => row],
     * or a status of 'locked' (with 'retry' seconds), 'invalid' or 'suspended'.
     *
     * @return array{status: string, user?: array, retry?: int}
     */
    public static function password(string $username, string $password, string $via): array
    {
        $ip = Http::remoteIp();
        $retry = Throttle::blocked([['login-user', $username], ['login-ip', $ip]]);
        if ($retry > 0) {
            return ['status' => 'locked', 'retry' => $retry];
        }
        [$user, $refused] = Auth::attempt($username, $password, $via);
        if ($user === null) {
            self::recordPasswordFailure($username);
            return ['status' => $refused ?? 'invalid'];
        }
        return ['status' => 'ok', 'user' => $user];
    }

    /** Counts a failed password step (also used when /admin/login refuses a non-admin). */
    public static function recordPasswordFailure(string $username): void
    {
        $ip = Http::remoteIp();
        $userLocked = Throttle::fail('login-user', $username);
        $ipLocked = Throttle::fail('login-ip', $ip);
        if ($userLocked || $ipLocked) {
            self::auditByUsername($username, 'auth.login_locked', ['ip' => Http::ip(), 'by' => $userLocked ? 'username' : 'address']);
        }
    }

    /**
     * After a correct password: completes the sign-in, or (TOTP on) opens the pending second step.
     * Returns 'done' or 'pending'.
     */
    public static function afterPassword(array $user, string $via, string $next = '/'): string
    {
        Throttle::clear('login-user', (string) $user['username']);
        $uid = (int) $user['id'];
        $tid = (int) $user['tenant_id'];
        if (!TwoFactor::totpEnabled($uid, $tid)) {
            self::complete($user, 'password', $via);
            return 'done';
        }
        if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
            session_regenerate_id(true);
        }
        unset($_SESSION['userId'], $_SESSION['username'], $_SESSION['role'], $_SESSION['group_id'], $_SESSION['acting_tenant_id']);
        $_SESSION['mfa'] = [
            'user_id' => $uid,
            'tenant_id' => $tid,
            'username' => (string) $user['username'],
            'domain' => Branding::currentDomain(),
            'via' => $via,
            'next' => self::safeNext($next),
            'expires' => time() + self::PENDING_TTL,
        ];
        return 'pending';
    }

    /** The pending second step of this session, or null (none, expired, or another domain). */
    public static function pending(): ?array
    {
        $p = $_SESSION['mfa'] ?? null;
        if (!is_array($p)) {
            return null;
        }
        if ((int) ($p['expires'] ?? 0) < time() || ($p['domain'] ?? null) !== Branding::currentDomain()) {
            unset($_SESSION['mfa']);
            return null;
        }
        return $p;
    }

    public static function cancelPending(): void
    {
        unset($_SESSION['mfa']);
    }

    /**
     * Completes the pending sign-in with a TOTP code ($kind 'totp') or a recovery code ('recovery').
     * Status: 'ok' (with 'next'), 'wrong', 'unreadable' (the TOTP secret cannot be decrypted),
     * 'locked' (with 'retry'), 'expired', 'invalid' or 'suspended'. Failures are throttled per user
     * and per address and audited in the user's tenant.
     *
     * @return array{status: string, next?: string, retry?: int}
     */
    public static function secondFactor(string $code, string $kind): array
    {
        $p = self::pending();
        if ($p === null) {
            return ['status' => 'expired'];
        }
        $uid = (int) $p['user_id'];
        $tid = (int) $p['tenant_id'];
        $ip = Http::remoteIp();
        $retry = Throttle::blocked([['2fa-user', (string) $uid], ['2fa-ip', $ip]]);
        if ($retry > 0) {
            return ['status' => 'locked', 'retry' => $retry];
        }

        $result = $kind === 'recovery'
            ? (TwoFactor::useRecoveryCode($uid, $tid, $code) ? 'ok' : 'wrong')
            : TwoFactor::verifyTotp($uid, $tid, $code);
        if ($result !== 'ok') {
            $userLocked = Throttle::fail('2fa-user', (string) $uid);
            $ipLocked = Throttle::fail('2fa-ip', $ip);
            Tenant::run($tid, static function () use ($uid, $p, $kind, $result, $userLocked, $ipLocked): void {
                $details = ['ip' => Http::ip(), 'method' => $kind, 'host' => Branding::currentDomain()];
                Audit::log($uid, $p['username'], 'auth.2fa_failed', $p['username'], $result === 'unreadable' ? $details + ['reason' => 'TOTP secret cannot be decrypted (APP_KEY missing or changed)'] : $details);
                if ($userLocked || $ipLocked) {
                    Audit::log($uid, $p['username'], 'auth.2fa_locked', $p['username'], $details + ['by' => $userLocked ? 'user' : 'address']);
                }
            });
            if ($userLocked || $ipLocked) {
                return ['status' => 'locked', 'retry' => Throttle::LIMITS['2fa-user'][1]];
            }
            return ['status' => $result];
        }

        $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE id = ?', [$uid]));
        if ($user === null || (int) $user['tenant_id'] !== $tid) {
            self::cancelPending();
            return ['status' => 'expired'];
        }
        $refused = Auth::gate($user, (string) $p['via']);
        if ($refused !== null) {
            self::cancelPending();
            return ['status' => $refused];
        }
        Throttle::clear('2fa-user', (string) $uid);
        self::complete($user, $kind === 'recovery' ? 'password+recovery' : 'password+totp', (string) $p['via']);
        if ($kind === 'recovery') {
            $left = TwoFactor::status($uid, $tid)['recovery_left'];
            Tenant::run($tid, static fn () => Audit::log($uid, (string) $user['username'], 'auth.recovery_code_used', (string) $user['username'], ['left' => $left, 'ip' => Http::ip()]));
        }
        return ['status' => 'ok', 'next' => (string) $p['next']];
    }

    /** Starts the session for $user and records the sign-in. */
    public static function complete(array $user, string $method, string $via): void
    {
        unset($_SESSION['mfa']);
        Auth::login($user);
        Tenant::run((int) $user['tenant_id'], static fn () => Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$user['id']]));
        Audit::log((int) $user['id'], (string) $user['username'], 'auth.login', (string) $user['username'], ['ip' => Http::ip(), 'method' => $method, 'via' => $via]);
    }

    /** A same-site path to go to after sign-in; anything else becomes '/'. */
    public static function safeNext(string $next): string
    {
        return (str_starts_with($next, '/') && !str_starts_with($next, '//') && !str_contains($next, '\\')) ? $next : '/';
    }

    /** Audits in the named user's tenant when the user exists, else as a platform event. */
    private static function auditByUsername(string $username, string $action, array $details): void
    {
        $tid = Tenant::system(static fn () => Database::scalar('SELECT tenant_id FROM users WHERE username = ?', [$username]));
        if ($tid === null) {
            Tenant::system(static fn () => Audit::log(null, $username, $action, $username, $details));
            return;
        }
        Tenant::run((int) $tid, static fn () => Audit::log(null, $username, $action, $username, $details));
    }
}
