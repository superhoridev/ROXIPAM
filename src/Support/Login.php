<?php

declare(strict_types=1);

namespace App\Support;

use App\Sso\SignIn;
use App\Sso\SsoSession;

/**
 * The sign-in sequence shared by /login, /api/auth/login and passkeys:
 *
 *   password    throttled per username and client address (locks), per client address across
 *               usernames (locks, looser) and per username alone (a soft signal that is audited
 *               and slows failures, but never locks, so nobody can lock a user out of another
 *               address), then Auth::attempt();
 *   second step when the user has TOTP on, or else email codes on (EmailTwoFactor::active), a
 *               correct password only opens a pending sign-in ($_SESSION['mfa']: user, domain,
 *               method, where to go next) that lasts PENDING_TTL seconds (EmailTwoFactor::TTL for
 *               email) on the same domain; with email a code is mailed right away, bound to this
 *               pending sign-in; the method's code or a recovery code completes it;
 *               without either, a password alone is refused to a user who has a passkey when their
 *               tenant requires two-factor sign-in (SignInPolicy);
 *   complete    a new session id and the session user (Auth::login), last_login_at, audit.
 *
 * A single sign-on takes the place of the password (afterSso()). Its second step can also be a
 * passkey, when that is the user's only one.
 *
 * A passkey completes the sign-in directly: it is both factors.
 */
final class Login
{
    public const PASSKEY_NEEDED = 'Your organisation requires two-factor sign-in, so a password alone is not enough: sign in with your passkey, on the domain it was created on. If you no longer have it, ask an administrator to reset your two-factor sign-in.';
    public const PENDING_TTL = 300;

    /**
     * Checks a username and password with throttling. Returns ['status' => 'ok', 'user' => row],
     * or a status of 'locked' (with 'retry' seconds), 'invalid' or 'suspended'.
     *
     * @return array{status: string, user?: array, retry?: int}
     */
    public static function password(string $username, string $password, string $via): array
    {
        $retry = self::passwordLockedFor($username);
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

    /** Seconds the password step stays locked for $username at this client address, 0 when open. */
    public static function passwordLockedFor(string $username): int
    {
        $ip = Throttle::address(Http::ip());
        return Throttle::blocked([['login-user-ip', Throttle::pair($username, $ip)], ['login-ip', $ip]]);
    }

    /** Counts a failed password step (sign-in, re-authentication, password change). */
    public static function recordPasswordFailure(string $username): void
    {
        $ip = Http::ip();
        $net = Throttle::address($ip);
        $pairLocked = Throttle::fail('login-user-ip', Throttle::pair($username, $net));
        $ipLocked = Throttle::fail('login-ip', $net);
        $signal = Throttle::fail('login-user', $username);
        if ($pairLocked || $ipLocked) {
            self::auditByUsername($username, 'auth.login_locked', ['ip' => $ip, 'by' => $pairLocked ? 'username+address' : 'address']);
        }
        if ($signal) {
            self::auditByUsername($username, 'auth.login_suspicious', ['ip' => $ip, 'failures' => Throttle::LIMITS['login-user'][0], 'window' => Throttle::LIMITS['login-user'][1]]);
            error_log("roxipam: {$username} reached " . Throttle::LIMITS['login-user'][0] . " failed sign-ins in 15 minutes (latest from {$ip})");
        }
        Throttle::softDelay('login-user', $username);
    }

    /**
     * After a correct password: completes the sign-in, or (TOTP on) opens the pending second step.
     * Returns 'done' or 'pending', or 'passkey' when the user's tenant requires two-factor sign-in and
     * their second step is a passkey: they must sign in with that (nothing is opened).
     */
    public static function afterPassword(array $user, string $via, string $next = '/'): string
    {
        Throttle::clear('login-user-ip', Throttle::pair((string) $user['username'], Throttle::address(Http::ip())));
        $uid = (int) $user['id'];
        $tid = (int) $user['tenant_id'];
        $method = self::codeMethod($uid, $tid);
        if ($method === null && SignInPolicy::state($user, false)['status'] === 'verify') {
            Tenant::run($tid, static fn () => Audit::log($uid, (string) $user['username'], 'auth.2fa_required', (string) $user['username'], ['ip' => Http::ip(), 'reason' => 'password alone refused: the account has a passkey']));
            return 'passkey';
        }
        if ($method === null) {
            self::complete($user, 'password', $via);
            return 'done';
        }
        self::openPending($user, $method, $via, $next, 'password');
        return 'pending';
    }

    /**
     * What a verified single sign-on must still ask of $user: 'totp', 'email' or 'passkey', or null.
     * The provider's own two-factor check is enough unless $ask (a code when the user has one) or a
     * sign-in policy that covers them ($forced: the provider's own switch) says otherwise. A passkey is
     * asked for only when the policy wants a second step and it is the only one they have.
     */
    public static function stepAfterSso(array $user, bool $ask, bool $forced): ?string
    {
        $verify = SignInPolicy::state($user, false, null, $forced)['status'] === 'verify';
        if (!$ask && !$verify) {
            return null;
        }
        return self::codeMethod((int) $user['id'], (int) $user['tenant_id']) ?? ($verify ? 'passkey' : null);
    }

    /** The code a second step asks this user for: 'totp', 'email', or null when they have neither. */
    private static function codeMethod(int $uid, int $tid): ?string
    {
        return TwoFactor::totpEnabled($uid, $tid) ? 'totp' : (EmailTwoFactor::active($uid, $tid) ? 'email' : null);
    }

    /**
     * After a verified single sign-on (App\Sso\SignIn): completes the sign-in, or opens the same
     * pending second step as a password when $step (stepAfterSso()) names one. $first names the
     * provider in the audit log, $sso is what the session keeps ($_SESSION['sso']).
     *
     * @param array{link: int, adopt?: array<string, mixed>} $sso
     */
    public static function afterSso(array $user, string $next, ?string $step, string $first, array $sso): string
    {
        if ($step === null) {
            self::complete($user, $first, 'sso', $sso);
            return 'done';
        }
        self::openPending($user, $step, 'sso', $next, $first, $sso);
        return 'pending';
    }

    /** Opens the pending second step ($_SESSION['mfa']) and mails a code when $method is 'email'. */
    private static function openPending(array $user, string $method, string $via, string $next, string $first, ?array $sso = null): void
    {
        $uid = (int) $user['id'];
        $tid = (int) $user['tenant_id'];
        if (session_status() === PHP_SESSION_ACTIVE && !headers_sent()) {
            session_regenerate_id(true);
        }
        unset($_SESSION['userId'], $_SESSION['username'], $_SESSION['role'], $_SESSION['group_id'], $_SESSION['acting_tenant_id'], $_SESSION['sso']);
        $_SESSION['mfa'] = [
            'user_id' => $uid,
            'tenant_id' => $tid,
            'username' => (string) $user['username'],
            'domain' => Branding::currentDomain(),
            'via' => $via,
            'next' => self::safeNext($next),
            'method' => $method,
            'first' => $first,
            'sso' => $sso,
            'expires' => time() + ($method === 'email' ? EmailTwoFactor::TTL : self::PENDING_TTL),
        ];
        if ($method === 'email') {
            $_SESSION['mfa']['binding'] = bin2hex(random_bytes(32));
            $_SESSION['mfa']['sent'] = EmailTwoFactor::issue($_SESSION['mfa']);
        }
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
     * Completes the pending sign-in with a recovery code ($kind 'recovery') or else the code of the
     * pending method (an authenticator code, or the emailed code when the method is 'email'). No code
     * completes one that waits for a passkey.
     * Status: 'ok' (with 'next'), 'wrong', 'code_expired' (no valid emailed code: send a new one), 'unreadable' (the TOTP secret cannot be decrypted),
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
        $ip = Http::ip();
        $net = Throttle::address($ip);
        $pair = Throttle::pair((string) $uid, $net);
        $retry = Throttle::blocked([['2fa-user-ip', $pair], ['2fa-ip', $net], ['2fa-user-ceiling', (string) $uid]]);
        if ($retry > 0) {
            return ['status' => 'locked', 'retry' => $retry];
        }

        if ($kind !== 'recovery' || ($p['method'] ?? '') === 'passkey') {
            $kind = (string) ($p['method'] ?? 'totp');
        }
        $result = match ($kind) {
            'recovery' => TwoFactor::useRecoveryCode($uid, $tid, $code) ? 'ok' : 'wrong',
            'email' => EmailTwoFactor::active($uid, $tid) ? str_replace('expired', 'code_expired', EmailTwoFactor::verify($p, $code)) : 'wrong',
            'totp' => TwoFactor::verifyTotp($uid, $tid, $code),
            default => 'wrong',
        };
        if ($result !== 'ok') {
            $pairLocked = Throttle::fail('2fa-user-ip', $pair);
            $ipLocked = Throttle::fail('2fa-ip', $net);
            $ceilingLocked = Throttle::fail('2fa-user-ceiling', (string) $uid);
            $signal = Throttle::fail('2fa-user', (string) $uid);
            $by = $pairLocked ? 'user+address' : ($ipLocked ? 'address' : ($ceilingLocked ? 'user' : null));
            Tenant::run($tid, static function () use ($uid, $p, $kind, $result, $by, $signal, $ip): void {
                $details = ['ip' => $ip, 'method' => $kind, 'host' => Branding::currentDomain()];
                Audit::log($uid, $p['username'], 'auth.2fa_failed', $p['username'], $result === 'unreadable' ? $details + ['reason' => 'TOTP secret cannot be decrypted (APP_KEY missing or changed)'] : $details);
                if ($by !== null) {
                    Audit::log($uid, $p['username'], 'auth.2fa_locked', $p['username'], $details + ['by' => $by]);
                }
                if ($signal) {
                    Audit::log($uid, $p['username'], 'auth.2fa_suspicious', $p['username'], $details + ['failures' => Throttle::LIMITS['2fa-user'][0], 'window' => Throttle::LIMITS['2fa-user'][1]]);
                }
            });
            if ($signal) {
                error_log("roxipam: {$p['username']} reached " . Throttle::LIMITS['2fa-user'][0] . " failed second-step codes in 15 minutes (latest from {$ip})");
            }
            Throttle::softDelay('2fa-user', (string) $uid);
            if ($by !== null) {
                return ['status' => 'locked', 'retry' => Throttle::LIMITS['2fa-user-ip'][1]];
            }
            return ['status' => $result];
        }

        $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE id = ?', [$uid]));
        if ($user === null || (int) $user['tenant_id'] !== $tid) {
            self::cancelPending();
            return ['status' => 'expired'];
        }
        $status = self::completePending($p, $user, $kind);
        if ($status !== 'ok') {
            return ['status' => $status];
        }
        Throttle::clear('2fa-user-ip', $pair);
        if ($kind === 'recovery') {
            $left = TwoFactor::status($uid, $tid)['recovery_left'];
            Tenant::run($tid, static fn () => Audit::log($uid, (string) $user['username'], 'auth.recovery_code_used', (string) $user['username'], ['left' => $left, 'ip' => Http::ip()]));
        }
        return ['status' => 'ok', 'next' => (string) $p['next']];
    }

    /**
     * Completes the pending sign-in $p of $user, whose second step ($kind) was just proven. Returns
     * 'ok', or 'invalid' or 'suspended' when the account may no longer sign in; either way it is over.
     */
    public static function completePending(array $p, array $user, string $kind): string
    {
        self::cancelPending();
        $refused = Auth::gate($user, (string) $p['via']);
        if ($refused !== null) {
            return $refused;
        }
        $sso = $p['sso'] ?? null;
        if ($sso !== null && ($sso = SignIn::adoptPending($sso, (int) $user['id'], (int) $user['tenant_id'])) === null) {
            return 'invalid';
        }
        self::complete($user, ($p['first'] ?? 'password') . '+' . $kind, (string) $p['via'], $sso);
        return 'ok';
    }

    /**
     * Starts the session for $user and records the sign-in.
     *
     * @param array{link: int}|null $sso set for a single sign-on
     */
    public static function complete(array $user, string $method, string $via, ?array $sso = null): void
    {
        unset($_SESSION['mfa'], $_SESSION['sso']);
        [$uid, $tid] = [(int) $user['id'], (int) $user['tenant_id']];
        if ($sso !== null) {
            $_SESSION['sso'] = $sso + ['at' => time()];
        }
        Auth::login($user, $method, SsoSession::provider($uid, $tid)['require_2fa'] ?? false);
        $setup = Auth::policyState()['status'] === 'setup';
        if ($setup && (str_starts_with($method, 'password') || $sso !== null)) {
            Reauth::grant('second-step', $uid);
        }
        Tenant::run((int) $user['tenant_id'], static fn () => Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$user['id']]));
        Audit::log((int) $user['id'], (string) $user['username'], 'auth.login', (string) $user['username'], ['ip' => Http::ip(), 'method' => $method, 'via' => $via] + ($setup ? ['two_factor_setup' => true] : []));
    }

    /** A same-site path to go to after sign-in; anything else becomes '/'. */
    public static function safeNext(string $next): string
    {
        return (str_starts_with($next, '/') && !str_starts_with($next, '//') && !str_contains($next, '\\') && preg_match('/[\x00-\x20\x7f]/', $next) !== 1 && strlen($next) <= 2048) ? $next : '/';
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
