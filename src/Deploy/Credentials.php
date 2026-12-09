<?php

namespace App\Deploy;

/**
 * Optional "remember for redeploys" storage. Secrets are sealed with XChaCha20-Poly1305 under
 * DEPLOY_SECRET_KEY (32 random bytes, base64) and bound to the node id, so a ciphertext copied
 * to another node's row does not decrypt. The sealed payload also carries the target they were
 * used on (method, host, port, user, pinned host key): a redeploy with saved credentials goes only
 * to that target and only to a host presenting that key. Without the key nothing can be remembered.
 */
final class Credentials
{
    private const PREFIX = 'v2:';
    public const BINDING = ['method', 'host', 'port', 'username', 'host_key'];
    public const FIELDS = ['private_key', 'passphrase', 'password', 'sudo_password'];

    public static function key(): ?string
    {
        $raw = trim((string) env('DEPLOY_SECRET_KEY', ''));
        if ($raw === '' || !function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            return null;
        }
        $key = base64_decode($raw, true);
        return ($key !== false && strlen($key) === SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) ? $key : null;
    }

    public static function available(): bool
    {
        return self::key() !== null;
    }

    public static function seal(int $nodeId, array $secrets, array $binding): string
    {
        $key = self::key();
        if ($key === null) {
            throw new \RuntimeException('DEPLOY_SECRET_KEY is not set or is not 32 bytes of base64');
        }
        $binding = array_intersect_key($binding, array_flip(self::BINDING));
        if (count($binding) !== count(self::BINDING)) {
            throw new \RuntimeException('the deploy target is incomplete');
        }
        $plain = json_encode([
            'secrets' => array_intersect_key($secrets, array_flip(self::FIELDS)),
            'binding' => $binding,
        ], JSON_UNESCAPED_SLASHES);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $cipher = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, self::ad($nodeId), $nonce, $key);
        sodium_memzero($plain);
        return self::PREFIX . base64_encode($nonce . $cipher);
    }

    /** Why saved credentials cannot be used, for the UI and errors; null when they open. */
    public static function problem(int $nodeId, ?string $sealed): ?string
    {
        if ($sealed === null || $sealed === '') {
            return null;
        }
        if (str_starts_with($sealed, 'v1:')) {
            return 'were saved by an older version without target binding; enter them again';
        }
        return self::open($nodeId, $sealed) === null ? 'cannot be decrypted: DEPLOY_SECRET_KEY missing or changed' : null;
    }

    /** "password deployer@203.0.113.7:22" for the UI and errors. */
    public static function describe(array $binding): string
    {
        return "{$binding['method']} {$binding['username']}@{$binding['host']}:{$binding['port']}";
    }

    /** @return array{secrets: array<string,string>, binding: array<string,mixed>}|null */
    public static function open(int $nodeId, ?string $sealed): ?array
    {
        $key = self::key();
        if ($key === null || $sealed === null || !str_starts_with($sealed, self::PREFIX)) {
            return null;
        }
        $raw = base64_decode(substr($sealed, strlen(self::PREFIX)), true);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if ($raw === false || strlen($raw) <= $n) {
            return null;
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw, $n), self::ad($nodeId), substr($raw, 0, $n), $key);
        if ($plain === false) {
            return null;
        }
        $data = json_decode($plain, true);
        sodium_memzero($plain);
        if (!is_array($data) || !is_array($data['secrets'] ?? null) || !is_array($data['binding'] ?? null)
            || count(array_intersect_key($data['binding'], array_flip(self::BINDING))) !== count(self::BINDING)) {
            return null;
        }
        return ['secrets' => array_intersect_key($data['secrets'], array_flip(self::FIELDS)), 'binding' => $data['binding']];
    }

    private static function ad(int $nodeId): string
    {
        return 'roxipam-scanner-node:' . $nodeId;
    }
}
