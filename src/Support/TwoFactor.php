<?php

declare(strict_types=1);

namespace App\Support;

/**
 * A user's second factors: the TOTP authenticator and its one-time recovery codes. Rows live in
 * the user's own tenant (user_totp, user_recovery_codes), which for a super-admin acting elsewhere
 * is not the acting tenant, so every method takes the user's id and tenant and runs in that tenant.
 *
 * The TOTP secret is sealed with APP_KEY, bound to the user id. A step is accepted once: the last
 * accepted step is stored and only later steps match. Recovery codes are 80-bit random strings
 * stored as SHA-256, each usable once.
 */
final class TwoFactor
{
    public const RECOVERY_CODES = 10;
    private const RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

    /** @return array{totp: bool, totp_pending: bool, recovery_left: int, passkeys: int, key: bool} */
    public static function status(int $userId, int $tenantId): array
    {
        return Tenant::run($tenantId, static function () use ($userId): array {
            $totp = Database::get('SELECT enabled_at FROM user_totp WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            return [
                'totp' => $totp !== null && $totp['enabled_at'] !== null,
                'totp_pending' => $totp !== null && $totp['enabled_at'] === null,
                'totp_enabled_at' => $totp['enabled_at'] ?? null,
                'recovery_left' => (int) Database::scalar('SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant AND used_at IS NULL', [$userId], 0),
                'passkeys' => (int) Database::scalar('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant', [$userId], 0),
                'key' => AppKey::available(),
            ];
        });
    }

    public static function totpEnabled(int $userId, int $tenantId): bool
    {
        return Tenant::run($tenantId, static fn (): bool => Database::scalar(
            'SELECT 1 FROM user_totp WHERE user_id = ? AND tenant_id = @tenant AND enabled_at IS NOT NULL',
            [$userId]
        ) !== null);
    }

    /** Starts (or restarts) enrolment: a new secret, stored sealed and not yet enabled. Returns the secret. */
    public static function beginTotp(int $userId, int $tenantId): string
    {
        $secret = Totp::generateSecret();
        $sealed = AppKey::seal($secret, 'totp:' . $userId);
        Tenant::run($tenantId, static function () use ($userId, $sealed): void {
            Database::run('DELETE FROM user_totp WHERE user_id = ? AND tenant_id = @tenant AND enabled_at IS NULL', [$userId]);
            Database::run('INSERT INTO user_totp (tenant_id, user_id, secret_enc) VALUES (@tenant, ?, ?)', [$userId, $sealed]);
        });
        return $secret;
    }

    /** The pending secret in clear (to show it again while enrolling), or null. */
    public static function pendingSecret(int $userId, int $tenantId): ?string
    {
        $row = Tenant::run($tenantId, static fn () => Database::get(
            'SELECT secret_enc FROM user_totp WHERE user_id = ? AND tenant_id = @tenant AND enabled_at IS NULL',
            [$userId]
        ));
        return $row === null ? null : AppKey::open((string) $row['secret_enc'], 'totp:' . $userId);
    }

    /**
     * Confirms enrolment with a code from the app. On success TOTP is on and the user gets a new
     * set of recovery codes (returned in clear, the only time they are). Null when the code is wrong.
     *
     * @return list<string>|null
     */
    public static function confirmTotp(int $userId, int $tenantId, string $code): ?array
    {
        $secret = self::pendingSecret($userId, $tenantId);
        $step = $secret === null ? null : Totp::match($secret, $code, null);
        if ($step === null) {
            return null;
        }
        return Tenant::run($tenantId, static fn (): ?array => Database::transaction(static function () use ($userId, $tenantId, $step): ?array {
            $done = Database::run(
                'UPDATE user_totp SET enabled_at = UTC_TIMESTAMP(), last_step = ? WHERE user_id = ? AND tenant_id = @tenant AND enabled_at IS NULL',
                [$step, $userId]
            )->changes;
            return $done === 1 ? self::newRecoveryCodes($userId, $tenantId) : null;
        }));
    }

    /**
     * Checks a sign-in code. Returns 'ok', 'wrong', or 'unreadable' (the secret does not open: APP_KEY
     * missing or changed). The step is claimed with a conditional UPDATE, so two requests racing with
     * the same code cannot both pass.
     */
    public static function verifyTotp(int $userId, int $tenantId, string $code): string
    {
        return Tenant::run($tenantId, static function () use ($userId, $code): string {
            $row = Database::get('SELECT secret_enc, last_step FROM user_totp WHERE user_id = ? AND tenant_id = @tenant AND enabled_at IS NOT NULL', [$userId]);
            if ($row === null) {
                return 'wrong';
            }
            $secret = AppKey::open((string) $row['secret_enc'], 'totp:' . $userId);
            if ($secret === null) {
                return 'unreadable';
            }
            $step = Totp::match($secret, $code, $row['last_step'] === null ? null : (int) $row['last_step']);
            if ($step === null) {
                return 'wrong';
            }
            $claimed = Database::run(
                'UPDATE user_totp SET last_step = ? WHERE user_id = ? AND tenant_id = @tenant AND (last_step IS NULL OR last_step < ?)',
                [$step, $userId, $step]
            )->changes;
            return $claimed === 1 ? 'ok' : 'wrong';
        });
    }

    /** Uses up one recovery code; true when it was valid and unused. */
    public static function useRecoveryCode(int $userId, int $tenantId, string $code): bool
    {
        $norm = self::normalizeRecovery($code);
        if (strlen($norm) !== 16) {
            return false;
        }
        return Tenant::run($tenantId, static fn (): bool => Database::run(
            'UPDATE user_recovery_codes SET used_at = UTC_TIMESTAMP() WHERE user_id = ? AND tenant_id = @tenant AND code_hash = ? AND used_at IS NULL',
            [$userId, hash('sha256', $norm)]
        )->changes === 1);
    }

    /**
     * Replaces the user's recovery codes with RECOVERY_CODES new ones and returns them in clear.
     *
     * @return list<string>
     */
    public static function newRecoveryCodes(int $userId, int $tenantId): array
    {
        $codes = [];
        for ($i = 0; $i < self::RECOVERY_CODES; $i++) {
            $raw = '';
            for ($j = 0; $j < 16; $j++) {
                $raw .= self::RECOVERY_ALPHABET[random_int(0, strlen(self::RECOVERY_ALPHABET) - 1)];
            }
            $codes[] = implode('-', str_split($raw, 4));
        }
        Tenant::run($tenantId, static function () use ($userId, $codes): void {
            Database::run('DELETE FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            foreach ($codes as $code) {
                Database::run('INSERT INTO user_recovery_codes (tenant_id, user_id, code_hash) VALUES (@tenant, ?, ?)', [$userId, hash('sha256', self::normalizeRecovery($code))]);
            }
        });
        return $codes;
    }

    /** Turns TOTP off and drops the recovery codes. Returns whether TOTP was on or pending. */
    public static function disableTotp(int $userId, int $tenantId): bool
    {
        return Tenant::run($tenantId, static function () use ($userId): bool {
            $had = Database::run('DELETE FROM user_totp WHERE user_id = ? AND tenant_id = @tenant', [$userId])->changes > 0;
            Database::run('DELETE FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
            return $had;
        });
    }

    /**
     * Admin reset: removes TOTP, recovery codes and every passkey and turns emailed codes off, so the
     * user signs in with the password alone and enrols again. Runs in the current (acting) tenant, where the caller found
     * the user.
     *
     * @return array{totp: int, recovery_codes: int, passkeys: int, email_codes: int}
     */
    public static function reset(int $userId): array
    {
        Database::run('DELETE FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId]);
        return [
            'totp' => Database::run('DELETE FROM user_totp WHERE user_id = ? AND tenant_id = @tenant', [$userId])->changes,
            'recovery_codes' => Database::run('DELETE FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant', [$userId])->changes,
            'passkeys' => Database::run('DELETE FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant', [$userId])->changes,
            'email_codes' => Database::run('UPDATE users SET email_2fa = 0 WHERE id = ? AND tenant_id = @tenant AND email_2fa = 1', [$userId])->changes,
        ];
    }

    private static function normalizeRecovery(string $code): string
    {
        return strtolower((string) preg_replace('/[^a-z0-9]/i', '', $code));
    }
}
