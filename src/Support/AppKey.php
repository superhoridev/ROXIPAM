<?php

declare(strict_types=1);

namespace App\Support;

/**
 * APP_KEY in .env: 32 random bytes, base64 (an optional "base64:" prefix is accepted). It seals
 * secrets the app must read back, today the TOTP secrets, with XChaCha20-Poly1305. Each sealed
 * value is bound to a context string (e.g. "totp:12"), so a ciphertext copied into another row
 * does not open. Without the key nothing new can be sealed and nothing sealed can be opened.
 */
final class AppKey
{
    private const PREFIX = 'k1:';

    public static function key(): ?string
    {
        $raw = trim((string) env('APP_KEY', ''));
        if (str_starts_with($raw, 'base64:')) {
            $raw = substr($raw, 7);
        }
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

    public static function seal(string $plain, string $context): string
    {
        $key = self::key();
        if ($key === null) {
            throw new \RuntimeException('APP_KEY is not set or is not 32 bytes of base64');
        }
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return self::PREFIX . base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, $context, $nonce, $key));
    }

    /** The plaintext, or null when the key is missing or changed or the value was not sealed for $context. */
    public static function open(string $sealed, string $context): ?string
    {
        $key = self::key();
        if ($key === null || !str_starts_with($sealed, self::PREFIX)) {
            return null;
        }
        $raw = base64_decode(substr($sealed, strlen(self::PREFIX)), true);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if ($raw === false || strlen($raw) <= $n) {
            return null;
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw, $n), $context, substr($raw, 0, $n), $key);
        return $plain === false ? null : $plain;
    }

    /** A new key in the .env format. */
    public static function generate(): string
    {
        return base64_encode(random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES));
    }

    /**
     * Makes sure the install has a key (database/migrate.php and install.sh): when APP_KEY is
     * missing and .env is writable, a new key goes into .env, replacing an empty `APP_KEY=` line
     * or appended at the end (on a new line, also when the file does not end in a newline). A key
     * that is set but malformed is never replaced: secrets sealed under it would be lost.
     *
     * @param callable(string): void $say
     */
    public static function ensure(callable $say, ?string $file = null): bool
    {
        if (self::available()) {
            return true;
        }
        $file ??= base_path('.env');
        $set = trim((string) env('APP_KEY', ''));
        if ($set !== '') {
            $say('  ! APP_KEY is set but is not 32 bytes of base64: TOTP sign-in is unavailable until it is fixed');
            return false;
        }
        if (!is_file($file) || !is_writable($file)) {
            $say('  ! APP_KEY is missing and ' . $file . ' is not writable: add APP_KEY=$(openssl rand -base64 32) to it to enable TOTP');
            return false;
        }
        $content = (string) file_get_contents($file);
        if (preg_match('/^\s*(?:export\s+)?APP_KEY\s*=\s*["\']?([^"\'\s#]+)/m', $content)) {
            $say('  ! .env has an APP_KEY this process did not load (an empty APP_KEY in the environment overrides it); left unchanged');
            return false;
        }
        $key = self::generate();
        $line = 'APP_KEY=' . $key;
        $replaced = preg_replace('/^[ \t]*(?:export[ \t]+)?APP_KEY[ \t]*=[ \t]*(?:""|\'\')?[ \t]*$/m', $line, $content, 1, $count);
        if ($count === 1) {
            $ok = file_put_contents($file, (string) $replaced, LOCK_EX) !== false;
        } else {
            $sep = ($content !== '' && !str_ends_with($content, "\n")) ? "\n" : '';
            $ok = file_put_contents($file, $sep . "# Encrypts TOTP secrets at rest. Back it up with the database; never change it.\n" . $line . "\n", FILE_APPEND | LOCK_EX) !== false;
        }
        if (!$ok) {
            $say('  ! could not write APP_KEY to ' . $file);
            return false;
        }
        $_ENV['APP_KEY'] = $key;
        $_SERVER['APP_KEY'] = $key;
        putenv('APP_KEY=' . $key);
        $say('  generated APP_KEY in ' . $file . ' (it encrypts TOTP secrets: back it up with the database)');
        return true;
    }
}
