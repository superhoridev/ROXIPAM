<?php

declare(strict_types=1);

namespace App\Support;

use App\Sso\Accounts;
use App\Sso\SsoSession;

/**
 * Re-authentication before a sensitive change: the current password of the signed-in user (or of
 * an API key's user), throttled and locked like a sign-in and audited when wrong. A stolen session
 * or key alone therefore cannot change sign-in factors or mint credentials that would outlive it.
 *
 * For an account without a password, or a linked one where passwords do not sign in, a sign-in or
 * confirmation at its provider within the last GRANT_TTL seconds, in this session, stands in for it.
 *
 * A change made in two requests (a passkey: options, then the browser's answer; an authenticator
 * app: setup, then the first code) asks for the password in the first and carries a grant to the
 * second: bound to this session, to the user and to one purpose, valid GRANT_TTL seconds, used once.
 */
final class Reauth
{
    public const GRANT_TTL = 300;

    /** Checks the request's `password` for user $uid of home tenant $tid; a 429 or 403 otherwise. */
    public static function require(int $uid, int $tid, string $username): void
    {
        $retry = Login::passwordLockedFor($username);
        if ($retry > 0) {
            Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
        }
        $password = Http::input('password', '');
        $hash = Tenant::run($tid, static fn () => Database::scalar('SELECT password_hash FROM users WHERE id = ? AND tenant_id = @tenant', [$uid]));
        if (is_string($hash) && ($password === '' || !Accounts::hasPassword($hash)) && SsoSession::confirmsHere($uid, $tid, $hash)) {
            if (SsoSession::confirmed()) {
                return;
            }
            Http::json(['error' => 'Confirm with your single sign-on first, on the Security page', 'confirm' => 'sso'], 403);
        }
        if (!is_string($password) || $password === '' || !is_string($hash) || !password_verify($password, $hash)) {
            Login::recordPasswordFailure($username);
            Tenant::run($tid, static fn () => Audit::log($uid, $username, 'auth.reauth_failed', $username, ['ip' => Http::ip()]));
            Http::error('Current password is incorrect', 403);
        }
    }

    /** After require(): lets the next step of $purpose go ahead in this session without the password again. */
    public static function grant(string $purpose, int $uid): void
    {
        $_SESSION['reauth'][$purpose] = ['user' => $uid, 'until' => time() + self::GRANT_TTL];
    }

    /** Whether this session holds an unexpired grant for $purpose and user $uid (without using it). */
    public static function granted(string $purpose, int $uid): bool
    {
        $g = $_SESSION['reauth'][$purpose] ?? null;
        return is_array($g) && (int) ($g['user'] ?? 0) === $uid && (int) ($g['until'] ?? 0) >= time();
    }

    /** Uses up the grant for $purpose. */
    public static function consume(string $purpose): void
    {
        unset($_SESSION['reauth'][$purpose]);
    }

    /** A 403 unless the session holds a grant for $purpose (asked for again after GRANT_TTL). */
    public static function requireGrant(string $purpose, int $uid): void
    {
        if (!self::granted($purpose, $uid)) {
            Http::error('Confirm with your current password first (it is asked for again after ' . intdiv(self::GRANT_TTL, 60) . ' minutes)', 403);
        }
    }
}
