<?php

declare(strict_types=1);

namespace App\Support;

use App\Mail\MailBrand;
use App\Mail\MailError;
use App\Mail\Mailer;
use App\Mail\SmtpConfig;

/**
 * An emailed one-time code as a user's second factor, for users without an authenticator app or a
 * passkey. The rule, enforced here and not only in the page:
 *
 *  - it can be turned on only with a verified address, a configured mail relay (the tenant's own or the Main SMTP), no TOTP secret
 *    (an abandoned setup does not count) and no passkey;
 *  - setting up TOTP or adding a passkey turns it off (those are stronger), and so does changing the
 *    address; an admin's 2FA reset turns it off too;
 *  - at sign-in it is used only while the address is verified and no authenticator app is on and no
 *    passkey exists (active()), whatever the flag says. An authenticator setup that was started but
 *    never finished does not switch it off.
 *
 * A code is 6 digits from random_int(), stored as HMAC-SHA256 under a per-code salt and APP_KEY,
 * valid TTL seconds, used once, bound to the user and to the pending sign-in it was sent for (a
 * random binding kept in that session only), superseded by the next one, compared in constant time
 * and burned after MAX_ATTEMPTS wrong tries. Sending is limited to one per RESEND_COOLDOWN and five
 * per user (twenty per address) per 15 minutes; wrong codes count in the same per-user and
 * per-address 2FA throttle buckets as authenticator codes. Recovery codes work as with TOTP.
 */
final class EmailTwoFactor
{
    public const TTL = 600;
    public const RESEND_COOLDOWN = 60;
    public const MAX_ATTEMPTS = 5;

    /**
     * @return array{address: ?string, verified: bool, enabled: bool, active: bool, blocked_by: ?string, mail_ready: bool, recovery_left: int}
     */
    public static function status(int $userId, int $tenantId): array
    {
        $v = EmailVerification::state($userId, $tenantId);
        $f = TwoFactor::status($userId, $tenantId);
        $blocked = $f['totp'] ? 'totp' : ($f['passkeys'] > 0 ? 'passkey' : null);
        return [
            'address' => $v['email'],
            'verified' => $v['verified'],
            'enabled' => $v['email_2fa'],
            'active' => $v['email_2fa'] && $v['verified'] && !$f['totp'] && $f['passkeys'] === 0,
            'blocked_by' => $blocked,
            'mail_ready' => SmtpConfig::ready($tenantId),
            'recovery_left' => $f['recovery_left'],
        ];
    }

    /** Whether sign-in must ask this user for an emailed code. */
    public static function active(int $userId, int $tenantId): bool
    {
        return self::status($userId, $tenantId)['active'];
    }

    /** Why it cannot be turned on now, or null when it can. */
    public static function refusal(int $userId, int $tenantId): ?string
    {
        $s = self::status($userId, $tenantId);
        return match (true) {
            $s['blocked_by'] === 'totp' => 'Email codes are off while an authenticator app is set up; the app is the stronger second step',
            $s['blocked_by'] === 'passkey' => 'Email codes are off while you have a passkey; remove your passkeys first, or set up an authenticator app instead',
            $s['address'] === null => 'Add an email address first',
            !$s['verified'] => 'Verify your email address first: open the link we sent to it',
            !$s['mail_ready'] => 'This server cannot send mail yet; ask an admin to set up mail under Settings > Mail',
            default => null,
        };
    }

    /** Turns it on and returns a new set of recovery codes, or throws with the refusal. @return list<string> */
    public static function enable(int $userId, int $tenantId): array
    {
        $why = self::refusal($userId, $tenantId);
        if ($why !== null) {
            throw new \DomainException($why);
        }
        Tenant::run($tenantId, static fn () => Database::run('UPDATE users SET email_2fa = 1 WHERE id = ? AND tenant_id = @tenant', [$userId]));
        return TwoFactor::newRecoveryCodes($userId, $tenantId);
    }

    /** Turns it off, drops pending codes and (without an authenticator app) the recovery codes. Returns whether it was on. */
    public static function disable(int $userId, int $tenantId): bool
    {
        $wasOn = Tenant::run($tenantId, static fn (): bool => Database::run('UPDATE users SET email_2fa = 0 WHERE id = ? AND tenant_id = @tenant AND email_2fa = 1', [$userId])->changes === 1);
        Tenant::run($tenantId, static fn () => Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]));
        if (!TwoFactor::totpEnabled($userId, $tenantId)) {
            Tenant::run($tenantId, static fn () => Database::run('DELETE FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]));
        }
        return $wasOn;
    }

    /**
     * Turns it off because a stronger factor arrived (TOTP set up, a passkey added); keeps the
     * recovery codes, which TOTP replaces itself. Audited. Returns whether it was on.
     */
    public static function supersede(int $userId, int $tenantId, string $username, string $by): bool
    {
        $wasOn = Tenant::run($tenantId, static fn (): bool => Database::run('UPDATE users SET email_2fa = 0 WHERE id = ? AND tenant_id = @tenant AND email_2fa = 1', [$userId])->changes === 1);
        Tenant::run($tenantId, static fn () => Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]));
        if ($wasOn) {
            Tenant::run($tenantId, static fn () => Audit::log($userId, $username, 'auth.email_2fa_disabled', $username, ['reason' => "superseded by {$by}"]));
        }
        return $wasOn;
    }

    /** "j•••@example.com": enough to recognise the address, not to learn it. */
    public static function mask(string $address): string
    {
        $at = strrpos($address, '@');
        if ($at === false) {
            return '•••';
        }
        $local = substr($address, 0, $at);
        return mb_substr($local, 0, 1) . '•••' . substr($address, $at);
    }

    /**
     * Sends a new code for the pending sign-in $p (Login::pending()), replacing earlier ones.
     * Returns ['status' => 'sent'] or 'cooldown'/'limited' (with 'retry'), 'unavailable' (no longer
     * active) or 'failed' (with the MailError's category; the error is audited, scrubbed).
     *
     * @return array{status: string, retry?: int, category?: string}
     */
    public static function issue(array $p): array
    {
        $uid = (int) $p['user_id'];
        $tid = (int) $p['tenant_id'];
        $ip = Http::ip();
        $state = EmailVerification::state($uid, $tid);
        if (!self::active($uid, $tid) || $state['email'] === null) {
            return ['status' => 'unavailable'];
        }
        $last = Tenant::run($tid, static fn () => Database::scalar(
            'SELECT TIMESTAMPDIFF(SECOND, MAX(created_at), UTC_TIMESTAMP()) FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$uid]
        ));
        if ($last !== null && (int) $last < self::RESEND_COOLDOWN) {
            return ['status' => 'cooldown', 'retry' => self::RESEND_COOLDOWN - (int) $last];
        }
        $net = Throttle::address($ip);
        $retry = Throttle::blocked([['email-code-user', (string) $uid], ['email-code-ip', $net]]);
        if ($retry > 0) {
            return ['status' => 'limited', 'retry' => $retry];
        }
        Throttle::fail('email-code-user', (string) $uid);
        Throttle::fail('email-code-ip', $net);
        $code = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $salt = bin2hex(random_bytes(16));
        Tenant::run($tid, static function () use ($uid, $p, $code, $salt): void {
            Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$uid]);
            Database::run(
                'INSERT INTO email_login_codes (tenant_id, user_id, binding, code_hash, salt, expires_at) VALUES (@tenant, ?, ?, ?, ?, UTC_TIMESTAMP() + INTERVAL ? SECOND)',
                [$uid, hash('sha256', (string) $p['binding']), self::hash($code, $salt), $salt, self::TTL]
            );
        });
        try {
            Mailer::sendTemplate('two-factor-code', (string) $state['email'], MailBrand::forUserOf($tid), [
                'code' => $code, 'username' => (string) $p['username'], 'minutes' => intdiv(self::TTL, 60), 'ip' => $ip, 'at' => gmdate('Y-m-d H:i') . ' UTC',
            ], $tid);
        } catch (MailError $e) {
            Tenant::run($tid, static function () use ($uid, $p, $e, $ip): void {
                Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$uid]);
                Audit::log($uid, (string) $p['username'], 'auth.email_code_failed', (string) $p['username'], ['ip' => $ip, 'category' => $e->category, 'error' => $e->getMessage()]);
            });
            return ['status' => 'failed', 'category' => $e->category];
        }
        Tenant::run($tid, static fn () => Audit::log($uid, (string) $p['username'], 'auth.email_code_sent', (string) $p['username'], ['ip' => $ip, 'to' => self::mask((string) $state['email'])]));
        return ['status' => 'sent'];
    }

    /** Checks a code for the pending sign-in $p: 'ok' (now used), 'wrong' or 'expired' (none valid: ask for a new one). */
    public static function verify(array $p, string $code): string
    {
        $uid = (int) $p['user_id'];
        $tid = (int) $p['tenant_id'];
        $code = (string) preg_replace('/\s+/', '', $code);
        $binding = hash('sha256', (string) ($p['binding'] ?? ''));
        return Tenant::run($tid, static function () use ($uid, $code, $binding): string {
            $row = Database::get(
                'SELECT id, binding, code_hash, salt, attempts FROM email_login_codes
                 WHERE user_id = ? AND tenant_id = @tenant AND used_at IS NULL AND expires_at > UTC_TIMESTAMP() ORDER BY id DESC LIMIT 1',
                [$uid]
            );
            if ($row === null || !hash_equals((string) $row['binding'], $binding) || (int) $row['attempts'] >= self::MAX_ATTEMPTS) {
                return 'expired';
            }
            if (!preg_match('/^\d{6}$/', $code) || !hash_equals((string) $row['code_hash'], self::hash($code, (string) $row['salt']))) {
                Database::run('UPDATE email_login_codes SET attempts = attempts + 1 WHERE id = ? AND tenant_id = @tenant', [$row['id']]);
                return 'wrong';
            }
            $claimed = Database::run(
                'UPDATE email_login_codes SET used_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND used_at IS NULL AND attempts < ?',
                [$row['id'], self::MAX_ATTEMPTS]
            )->changes;
            return $claimed === 1 ? 'ok' : 'expired';
        });
    }

    private static function hash(string $code, string $salt): string
    {
        return hash_hmac('sha256', $code, $salt . (AppKey::key() ?? ''));
    }
}
