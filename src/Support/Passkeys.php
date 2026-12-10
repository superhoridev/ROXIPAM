<?php

declare(strict_types=1);

namespace App\Support;

use lbuchs\WebAuthn\Binary\ByteBuffer;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;

/**
 * Passkeys (WebAuthn) on lbuchs/webauthn. The relying party id is the request host, so a passkey
 * belongs to the domain it was registered on (ipam.example.com and ipam.acme.example are two RPs)
 * and the browser only offers it there. On top of the library's checks (type, challenge,
 * rpIdHash, user presence, signature, counter) the origin must be exactly this host's origin and
 * the stored credential must belong to this RP id. Challenges live in the session for
 * CHALLENGE_TTL seconds and are used once. User verification (PIN or biometric) is required at
 * registration and sign-in: a passkey replaces both the password and the second factor, so
 * presence alone (a touch on a stolen key) must not be enough.
 */
final class Passkeys
{
    public const CHALLENGE_TTL = 300;
    public const MAX_NAME = 100;

    /** The RP id: the request host, lower case, without the port (no www. folding: that is another origin). */
    public static function rpId(): string
    {
        $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ($_SERVER['SERVER_NAME'] ?? '')));
        return (string) preg_replace('/:\d+$/', '', trim($host));
    }

    /** The exact origin a browser on this host reports: scheme, host and (non-default) port. */
    public static function origin(): string
    {
        $https = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
            || strtolower((string) ($_SERVER['REQUEST_SCHEME'] ?? '')) === 'https';
        return ($https ? 'https' : 'http') . '://' . strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    }

    /** Passkeys need a secure origin: https, or http on localhost for development. */
    public static function supportedHere(): bool
    {
        $rp = self::rpId();
        return $rp !== '' && (str_starts_with(self::origin(), 'https://') || $rp === 'localhost');
    }

    private static function lib(): WebAuthn
    {
        return new WebAuthn((string) (Branding::all()['site_name'] ?? 'ROXIPAM'), self::rpId(), null, true);
    }

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64u(mixed $text): ?string
    {
        if (!is_string($text) || $text === '' || !preg_match('/^[A-Za-z0-9_-]+={0,2}$/', $text)) {
            return null;
        }
        $bin = base64_decode(strtr($text, '-_', '+/'), true);
        return $bin === false ? null : $bin;
    }

    /** The user's WebAuthn user handle: reused across their passkeys, else 32 new random bytes. */
    private static function userHandle(int $userId, int $tenantId): string
    {
        $h = Tenant::run($tenantId, static fn () => Database::scalar(
            'SELECT user_handle FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant ORDER BY id LIMIT 1',
            [$userId]
        ));
        return is_string($h) && $h !== '' ? $h : self::b64u(random_bytes(32));
    }

    /** navigator.credentials.create() options for the signed-in user on this host. */
    public static function createOptions(int $userId, int $tenantId, string $username): array
    {
        $handle = self::userHandle($userId, $tenantId);
        $exclude = Tenant::run($tenantId, static fn () => Database::all(
            'SELECT credential_id FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant AND rp_id = ?',
            [$userId, self::rpId()]
        ));
        $wa = self::lib();
        $args = $wa->getCreateArgs(
            (string) self::unb64u($handle), $username, $username, 120, 'required', 'required', null,
            array_values(array_filter(array_map(static fn (array $r) => self::unb64u($r['credential_id']), $exclude)))
        );
        $args->publicKey->attestation = 'none';
        $args->publicKey->extensions = (object) ['credProps' => true];
        $_SESSION['webauthn_create'] = [
            'challenge' => self::b64u($wa->getChallenge()->getBinaryString()),
            'rp_id' => self::rpId(),
            'user_id' => $userId,
            'handle' => $handle,
            'expires' => time() + self::CHALLENGE_TTL,
        ];
        return json_decode((string) json_encode($args), true);
    }

    /**
     * Verifies a registration response and stores the passkey. Returns the new row id.
     *
     * @throws \RuntimeException with a message safe to show
     */
    public static function register(int $userId, int $tenantId, array $input, string $name): int
    {
        $state = $_SESSION['webauthn_create'] ?? null;
        unset($_SESSION['webauthn_create']);
        if (!is_array($state) || $state['expires'] < time() || $state['rp_id'] !== self::rpId() || (int) $state['user_id'] !== $userId) {
            throw new \RuntimeException('The passkey request expired. Try again.');
        }
        $clientData = self::unb64u($input['clientDataJSON'] ?? null);
        $attestation = self::unb64u($input['attestationObject'] ?? null);
        if ($clientData === null || $attestation === null) {
            throw new \RuntimeException('Malformed passkey response');
        }
        self::assertOrigin($clientData);
        try {
            $data = self::lib()->processCreate($clientData, $attestation, new ByteBuffer((string) self::unb64u($state['challenge'])), true, true, false, false);
        } catch (WebAuthnException $e) {
            throw new \RuntimeException('The passkey could not be verified: ' . $e->getMessage());
        }
        $credentialId = self::b64u((string) $data->credentialId);
        if (strlen($credentialId) > 255) {
            throw new \RuntimeException('This authenticator\'s credential id is too long');
        }
        $aaguid = is_string($data->AAGUID ?? null) && strlen($data->AAGUID) === 16 ? self::uuid($data->AAGUID) : null;
        $exists = Tenant::system(static fn () => Database::scalar('SELECT 1 FROM webauthn_credentials WHERE credential_id = ?', [$credentialId]));
        if ($exists !== null) {
            throw new \RuntimeException('This passkey is already registered');
        }
        return Tenant::run($tenantId, static fn (): int => Database::run(
            'INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key, sign_count, aaguid, backed_up)
             VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$userId, $credentialId, $state['handle'], self::rpId(), $name, (string) $data->credentialPublicKey, (int) ($data->signatureCounter ?? 0), $aaguid, !empty($data->isBackedUp) ? 1 : 0]
        )->lastInsertRowid);
    }

    /** navigator.credentials.get() options for a passwordless sign-in (discoverable credentials, any user). */
    public static function getOptions(): array
    {
        $wa = self::lib();
        $args = $wa->getGetArgs([], 120, true, true, true, true, true, 'required');
        $_SESSION['webauthn_get'] = [
            'challenge' => self::b64u($wa->getChallenge()->getBinaryString()),
            'rp_id' => self::rpId(),
            'expires' => time() + self::CHALLENGE_TTL,
        ];
        return json_decode((string) json_encode($args), true);
    }

    /**
     * Verifies a sign-in assertion. Returns [credential row, null] on success, else [row or null,
     * reason] where reason is for the audit log only (the client always gets the generic error):
     * 'expired', 'malformed', 'unknown', 'other-domain', 'handle', 'origin', 'counter' or the
     * library's message.
     *
     * @return array{0: ?array, 1: ?string}
     */
    public static function verifyAssertion(array $input): array
    {
        $state = $_SESSION['webauthn_get'] ?? null;
        unset($_SESSION['webauthn_get']);
        if (!is_array($state) || $state['expires'] < time() || $state['rp_id'] !== self::rpId()) {
            return [null, 'expired'];
        }
        $id = self::unb64u($input['id'] ?? null);
        $clientData = self::unb64u($input['clientDataJSON'] ?? null);
        $authData = self::unb64u($input['authenticatorData'] ?? null);
        $signature = self::unb64u($input['signature'] ?? null);
        if ($id === null || $clientData === null || $authData === null || $signature === null) {
            return [null, 'malformed'];
        }
        $row = Tenant::system(static fn () => Database::get('SELECT * FROM webauthn_credentials WHERE credential_id = ?', [self::b64u($id)]));
        if ($row === null) {
            return [null, 'unknown'];
        }
        if ($row['rp_id'] !== self::rpId()) {
            return [$row, 'other-domain'];
        }
        $handle = $input['userHandle'] ?? null;
        if (is_string($handle) && $handle !== '' && self::unb64u($handle) !== self::unb64u($row['user_handle'])) {
            return [$row, 'handle'];
        }
        try {
            self::assertOrigin($clientData);
        } catch (\RuntimeException) {
            return [$row, 'origin'];
        }
        try {
            self::lib()->processGet($clientData, $authData, $signature, (string) $row['public_key'], new ByteBuffer((string) self::unb64u($state['challenge'])), (int) $row['sign_count'], true, true);
        } catch (WebAuthnException $e) {
            if ($e->getCode() === WebAuthnException::SIGNATURE_COUNTER) {
                Tenant::run((int) $row['tenant_id'], static fn () => Database::run(
                    'UPDATE webauthn_credentials SET clone_warning_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant',
                    [$row['id']]
                ));
                return [$row, 'counter'];
            }
            return [$row, $e->getMessage()];
        }
        $count = unpack('N', substr($authData, 33, 4))[1] ?? 0;
        Tenant::run((int) $row['tenant_id'], static fn () => Database::run(
            'UPDATE webauthn_credentials SET sign_count = GREATEST(sign_count, ?), last_used_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant',
            [(int) $count, $row['id']]
        ));
        return [$row, null];
    }

    /** The user's passkeys on every domain, newest first, for the security page. */
    public static function list(int $userId, int $tenantId): array
    {
        $rows = Tenant::run($tenantId, static fn () => Database::all(
            'SELECT id, name, rp_id, aaguid, backed_up, created_at, last_used_at, clone_warning_at
             FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant ORDER BY id DESC',
            [$userId]
        ));
        $here = self::rpId();
        return array_map(static fn (array $r): array => [
            'id' => (int) $r['id'],
            'name' => $r['name'],
            'domain' => $r['rp_id'],
            'this_domain' => $r['rp_id'] === $here,
            'synced' => (int) $r['backed_up'] === 1,
            'created_at' => $r['created_at'],
            'last_used_at' => $r['last_used_at'],
            'clone_warning_at' => $r['clone_warning_at'],
        ], $rows);
    }

    public static function cleanName(mixed $name): string
    {
        $name = trim((string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', is_string($name) ? $name : ''));
        if ($name === '') {
            $name = 'Passkey';
        }
        return mb_substr($name, 0, self::MAX_NAME);
    }

    /** @throws \RuntimeException when the client data was not made by a browser on this exact origin */
    private static function assertOrigin(string $clientDataJSON): void
    {
        $cd = json_decode($clientDataJSON, true);
        if (!is_array($cd) || !is_string($cd['origin'] ?? null) || strtolower($cd['origin']) !== self::origin() || !self::supportedHere()) {
            throw new \RuntimeException('The passkey response came from another site');
        }
        if (!empty($cd['crossOrigin'])) {
            throw new \RuntimeException('The passkey response came from a cross-origin frame');
        }
    }

    private static function uuid(string $bin): string
    {
        $h = bin2hex($bin);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }
}
