<?php

declare(strict_types=1);

namespace App\Support;

use App\Mail\MailBrand;
use App\Mail\MailError;
use App\Mail\Mailer;
use App\Mail\SmtpConfig;

/**
 * Whether a user's email address is theirs. An address counts as verified only after the link
 * mailed to it is used: a 256-bit token, stored as SHA-256, single use, valid TTL seconds, bound to
 * the user and to the exact address it was sent to. Sending a new link and every change of the
 * address delete the user's earlier links. The link opens a page that, for the signed-in owner of
 * the token only, asks to confirm (a POST), so a mail scanner fetching the link changes nothing.
 *
 * The rule for an unverified address: it receives verification links and nothing else. It cannot
 * receive sign-in codes, so email two-factor cannot be turned on with it, and changing a verified
 * address turns email two-factor off until the new one is verified and it is turned on again.
 */
final class EmailVerification
{
    public const TTL = 86400;
    public const RESEND_COOLDOWN = 60;

    public static function validAddress(mixed $address): bool
    {
        return is_string($address) && $address !== '' && strlen($address) <= 191
            && !preg_match('/[\x00-\x1f\x7f]/', $address) && filter_var($address, FILTER_VALIDATE_EMAIL) !== false;
    }

    /** @return array{email: ?string, verified: bool, verified_at: ?string, email_2fa: bool} */
    public static function state(int $userId, int $tenantId): array
    {
        $row = Tenant::run($tenantId, static fn () => Database::get('SELECT email, email_verified_at, email_2fa FROM users WHERE id = ? AND tenant_id = @tenant', [$userId]));
        $email = ($row['email'] ?? null) !== null && $row['email'] !== '' ? (string) $row['email'] : null;
        return [
            'email' => $email,
            'verified' => $email !== null && ($row['email_verified_at'] ?? null) !== null,
            'verified_at' => $email !== null ? ($row['email_verified_at'] ?? null) : null,
            'email_2fa' => (int) ($row['email_2fa'] ?? 0) === 1,
        ];
    }

    /**
     * Stores a new address (or none) for the user: unverified, its earlier links and sign-in codes
     * gone, email two-factor off. Returns what changed: ['changed' => bool, 'email_2fa_off' => bool].
     * The same address again changes nothing.
     *
     * @return array{changed: bool, email_2fa_off: bool}
     */
    public static function setAddress(int $userId, int $tenantId, ?string $address): array
    {
        $address = $address === null || trim($address) === '' ? null : trim($address);
        return Tenant::run($tenantId, static function () use ($userId, $address): array {
            $cur = Database::get('SELECT email, email_2fa FROM users WHERE id = ? AND tenant_id = @tenant', [$userId]);
            if ($cur === null) {
                return ['changed' => false, 'email_2fa_off' => false];
            }
            $before = ($cur['email'] ?? '') === '' ? null : (string) $cur['email'];
            if ($before === $address) {
                return ['changed' => false, 'email_2fa_off' => false];
            }
            Database::run('UPDATE users SET email = ?, email_verified_at = NULL, email_2fa = 0 WHERE id = ? AND tenant_id = @tenant', [$address, $userId]);
            Database::run('DELETE FROM email_verifications WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            return ['changed' => true, 'email_2fa_off' => (int) $cur['email_2fa'] === 1];
        });
    }

    /**
     * Mails a new verification link to the user's stored, unverified address, replacing earlier
     * links. Returns ['status' => 'sent'] or a status of 'none' (no address), 'verified',
     * 'not_configured' (neither the tenant's SMTP nor the Main SMTP is set up), 'cooldown' or 'limited' (with 'retry' seconds) or 'failed'
     * (with the MailError). Rate limits: one per RESEND_COOLDOWN, five per user, 30 per tenant and
     * three per recipient address (install-wide) per hour, so an admin creating accounts cannot turn
     * the server into a mailer for arbitrary addresses.
     *
     * @return array{status: string, retry?: int, error?: MailError, address?: string}
     */
    public static function send(int $userId, int $tenantId): array
    {
        $user = Tenant::run($tenantId, static fn () => Database::get('SELECT id, username, email, email_verified_at FROM users WHERE id = ? AND tenant_id = @tenant', [$userId]));
        $address = (string) ($user['email'] ?? '');
        if ($user === null || $address === '') {
            return ['status' => 'none'];
        }
        if ($user['email_verified_at'] !== null) {
            return ['status' => 'verified'];
        }
        if (!SmtpConfig::ready($tenantId)) {
            return ['status' => 'not_configured'];
        }
        $last = Tenant::run($tenantId, static fn () => Database::scalar(
            'SELECT TIMESTAMPDIFF(SECOND, MAX(created_at), UTC_TIMESTAMP()) FROM email_verifications WHERE user_id = ? AND tenant_id = @tenant', [$userId]
        ));
        if ($last !== null && (int) $last < self::RESEND_COOLDOWN) {
            return ['status' => 'cooldown', 'retry' => self::RESEND_COOLDOWN - (int) $last];
        }
        $buckets = [['email-verify-user', (string) $userId], ['email-verify-tenant', (string) $tenantId], ['email-verify-address', strtolower($address)]];
        $retry = Throttle::blocked($buckets);
        if ($retry > 0) {
            return ['status' => 'limited', 'retry' => $retry, 'address' => $address];
        }
        foreach ($buckets as [$kind, $value]) {
            Throttle::fail($kind, $value);
        }
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        Tenant::run($tenantId, static function () use ($userId, $address, $token): void {
            Database::run('DELETE FROM email_verifications WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            Database::run(
                'INSERT INTO email_verifications (tenant_id, user_id, address, token_hash, expires_at) VALUES (@tenant, ?, ?, ?, UTC_TIMESTAMP() + INTERVAL ? SECOND)',
                [$userId, $address, hash('sha256', $token), self::TTL]
            );
        });
        $brand = MailBrand::forUserOf($tenantId);
        try {
            Mailer::sendTemplate('verify-email', $address, $brand, [
                'url' => $brand->url('/verify-email?token=' . $token), 'username' => (string) $user['username'], 'hours' => intdiv(self::TTL, 3600), 'address' => $address,
            ], $tenantId);
        } catch (MailError $e) {
            return ['status' => 'failed', 'error' => $e, 'address' => $address];
        }
        return ['status' => 'sent', 'address' => $address];
    }

    /**
     * The link's state for the signed-in user: 'ok' (with 'address'), or 'invalid' for a token that
     * is unknown, used, expired, another user's or for an address the user no longer has. The
     * answer never says which.
     *
     * @return array{status: string, address?: string}
     */
    public static function check(string $token, int $userId, int $tenantId): array
    {
        $row = self::row($token, $userId, $tenantId);
        return $row === null ? ['status' => 'invalid'] : ['status' => 'ok', 'address' => (string) $row['address']];
    }

    /** Uses the link: true when it verified the user's current address. */
    public static function confirm(string $token, int $userId, int $tenantId): bool
    {
        $row = self::row($token, $userId, $tenantId);
        if ($row === null) {
            return false;
        }
        return Tenant::run($tenantId, static fn (): bool => Database::transaction(static function () use ($row, $userId): bool {
            $used = Database::run(
                'UPDATE email_verifications SET used_at = UTC_TIMESTAMP() WHERE id = ? AND user_id = ? AND tenant_id = @tenant AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()',
                [$row['id'], $userId]
            )->changes === 1;
            if (!$used) {
                return false;
            }
            return Database::run(
                'UPDATE users SET email_verified_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND email = ? AND email_verified_at IS NULL',
                [$userId, $row['address']]
            )->changes === 1;
        }));
    }

    private static function row(string $token, int $userId, int $tenantId): ?array
    {
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $token)) {
            return null;
        }
        return Tenant::run($tenantId, static fn () => Database::get(
            'SELECT v.id, v.address FROM email_verifications v JOIN users u ON u.id = v.user_id AND u.tenant_id = v.tenant_id
             WHERE v.token_hash = ? AND v.tenant_id = @tenant AND v.user_id = ? AND v.used_at IS NULL AND v.expires_at > UTC_TIMESTAMP() AND u.email = v.address',
            [hash('sha256', $token), $userId]
        ));
    }
}
