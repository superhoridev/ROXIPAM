<?php

declare(strict_types=1);

namespace App\Hypervisor;

use App\Deploy\Credentials;

/**
 * Credentials at rest for every hypervisor provider: a JSON object of strings sealed with
 * XChaCha20-Poly1305 under DEPLOY_SECRET_KEY, prefixed `v1:`. The additional data binds the
 * ciphertext to a provider, a server row id and its host, so a value copied to another row, another
 * provider or re-pointed at another host does not open.
 */
final class Sealer
{
    private const PREFIX = 'v1:';

    /** Why credentials cannot be sealed here, or null when they can. */
    public static function problem(): ?string
    {
        if (!function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            return 'the PHP sodium extension is not installed';
        }
        if (Credentials::key() === null) {
            return trim((string) env('DEPLOY_SECRET_KEY', '')) === ''
                ? 'DEPLOY_SECRET_KEY is not set in .env, so credentials cannot be stored encrypted'
                : 'DEPLOY_SECRET_KEY is not 32 bytes of base64';
        }
        return null;
    }

    public static function isSealed(?string $value): bool
    {
        return $value !== null && str_starts_with($value, self::PREFIX);
    }

    public static function ad(string $provider, int $id, string $host): string
    {
        return "roxipam:{$provider}:{$id}:{$host}";
    }

    /** @param array<string, string> $fields */
    public static function seal(string $ad, array $fields): string
    {
        $secret = Credentials::key();
        if ($secret === null) {
            throw new \RuntimeException(self::problem() ?? 'DEPLOY_SECRET_KEY is not usable');
        }
        $plain = json_encode($fields, JSON_UNESCAPED_SLASHES);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, $ad, $nonce, $secret);
        sodium_memzero($plain);
        return self::PREFIX . base64_encode($nonce . $cipher);
    }

    /**
     * The sealed fields, or null when the value is missing, foreign, tampered with, sealed under
     * another key or lacks one of $required as a string.
     *
     * @param list<string> $required
     * @return array<string, string>|null
     */
    public static function open(string $ad, ?string $sealed, array $required): ?array
    {
        $secret = Credentials::key();
        if ($secret === null || $sealed === null || !str_starts_with($sealed, self::PREFIX)) {
            return null;
        }
        $raw = base64_decode(substr($sealed, strlen(self::PREFIX)), true);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if ($raw === false || strlen($raw) <= $n) {
            return null;
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw, $n), $ad, substr($raw, 0, $n), $secret);
        if ($plain === false) {
            return null;
        }
        $data = json_decode($plain, true);
        sodium_memzero($plain);
        if (!is_array($data)) {
            return null;
        }
        $out = [];
        foreach ($required as $field) {
            if (!is_string($data[$field] ?? null)) {
                return null;
            }
            $out[$field] = $data[$field];
        }
        return $out;
    }
}
