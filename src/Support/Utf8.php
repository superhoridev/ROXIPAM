<?php

namespace App\Support;

/**
 * UTF-8 string helpers in plain PHP (PCRE only), so code shipped in the scanner agent bundle never
 * needs the mbstring extension, which scanner nodes may not have. Invalid input is scrubbed first, so
 * every result is valid UTF-8 and lengths count characters the way mbstring does for valid text.
 */
final class Utf8
{
    private const SEQUENCE = '[\x00-\x7F]|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}'
        . '|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}';

    private const TRUNCATED = '\xE0[\xA0-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]|\xED[\x80-\x9F]|\xF0[\x90-\xBF][\x80-\xBF]?'
        . '|[\xF1-\xF3][\x80-\xBF]{1,2}|\xF4[\x80-\x8F][\x80-\xBF]?';

    public static function isValid(string $s): bool
    {
        return preg_match('//u', $s) === 1;
    }

    /** Each maximal invalid subsequence becomes '?', as mb_scrub($s, 'UTF-8') does. */
    public static function scrub(string $s): string
    {
        if (self::isValid($s)) {
            return $s;
        }
        return (string) preg_replace_callback(
            '/((?:' . self::SEQUENCE . ')+)|(?:' . self::TRUNCATED . '|[\x80-\xFF])/s',
            static fn (array $m): string => ($m[1] ?? '') !== '' ? $m[1] : '?',
            $s
        );
    }

    public static function length(string $s): int
    {
        $s = self::scrub($s);
        return strlen($s) - (int) preg_match_all('/[\x80-\xBF]/', $s);
    }

    /** The first $max characters. */
    public static function prefix(string $s, int $max): string
    {
        $s = self::scrub($s);
        if ($max <= 0) {
            return '';
        }
        if (strlen($s) <= $max) {
            return $s;
        }
        $chars = 0;
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            if ((ord($s[$i]) & 0xC0) !== 0x80 && $chars++ === $max) {
                return substr($s, 0, $i);
            }
        }
        return $s;
    }

    /** At most $max characters: longer text keeps $max - 1 of them and ends in '…'. */
    public static function truncate(string $s, int $max): string
    {
        $s = self::scrub($s);
        return self::length($s) > $max ? self::prefix($s, $max - 1) . '…' : $s;
    }
}
