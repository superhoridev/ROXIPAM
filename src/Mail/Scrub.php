<?php

declare(strict_types=1);

namespace App\Mail;

/**
 * Removes credentials from anything an SMTP server or PHP said before it reaches an answer, the audit
 * log or the PHP log. A server may echo the username, the password, or the base64 it was sent in
 * (AUTH LOGIN sends each one base64-encoded, AUTH PLAIN sends "\0user\0pass" as one base64 string),
 * so every one of those forms is replaced, and the result is cut to one line of at most 300 bytes.
 */
final class Scrub
{
    public const MASK = '[redacted]';

    /** @param list<string> $secrets */
    public static function text(string $text, array $secrets): string
    {
        $needles = [];
        $plain = array_values(array_filter($secrets, static fn (string $s): bool => $s !== ''));
        foreach ($plain as $s) {
            $needles[] = $s;
            $needles[] = base64_encode($s);
            $needles[] = rawurlencode($s);
        }
        if ($plain !== []) {
            $user = $secrets[0] ?? '';
            $pass = $secrets[1] ?? '';
            $needles[] = base64_encode("\0" . $user . "\0" . $pass);
            $needles[] = rtrim(base64_encode("\0" . $user . "\0" . $pass), '=');
        }
        $needles = array_values(array_unique(array_filter($needles, static fn (string $n): bool => $n !== '')));
        usort($needles, static fn (string $a, string $b): int => strlen($b) <=> strlen($a));
        foreach ($needles as $n) {
            $text = str_ireplace($n, self::MASK, $text);
        }
        foreach ($plain as $s) {
            $b64 = rtrim(base64_encode($s), '=');
            if (strlen($b64) >= 4) {
                $text = str_replace($b64, self::MASK, $text);
            }
        }
        $text = (string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $text);
        $text = trim((string) preg_replace('/\s+/', ' ', $text));
        if (strlen($text) > 300) {
            $text = mb_strcut($text, 0, 297, 'UTF-8') . '...';
        }
        return mb_check_encoding($text, 'UTF-8') ? $text : (string) mb_convert_encoding($text, 'UTF-8', 'UTF-8');
    }
}
