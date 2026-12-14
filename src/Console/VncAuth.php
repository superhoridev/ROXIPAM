<?php

declare(strict_types=1);

namespace App\Console;

/**
 * RFB "VNC Authentication" (security type 2), done by the relay so the console password never
 * reaches the browser: the response to the server's 16-byte challenge is the challenge encrypted
 * with DES-ECB under the password (first 8 bytes, zero-padded, each byte bit-reversed, as every
 * VNC server expects). DES is implemented here because OpenSSL 3 only ships it in its legacy
 * provider, which stock PHP builds do not load. It is used for nothing else.
 */
final class VncAuth
{
    private const PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
    private const PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
    private const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    private const IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
    private const FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25];
    private const E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
    private const P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
    private const S = [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
            4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
            0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
            13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
            10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
            4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
            9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
            1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
            7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ];

    /** The 16-byte answer to a VNC Authentication challenge. */
    public static function response(#[\SensitiveParameter] string $password, string $challenge): string
    {
        $key = '';
        $pw = str_pad(substr($password, 0, 8), 8, "\0");
        for ($i = 0; $i < 8; $i++) {
            $b = ord($pw[$i]);
            $r = 0;
            for ($j = 0; $j < 8; $j++) {
                $r |= (($b >> $j) & 1) << (7 - $j);
            }
            $key .= chr($r);
        }
        return self::encryptBlock($key, substr($challenge, 0, 8)) . self::encryptBlock($key, substr($challenge, 8, 8));
    }

    /** DES-ECB of one 8-byte block (FIPS 46-3). */
    public static function encryptBlock(#[\SensitiveParameter] string $key, string $block): string
    {
        $kb = self::bits($key);
        $k = array_map(static fn ($p) => $kb[$p - 1], self::PC1);
        $c = array_slice($k, 0, 28);
        $d = array_slice($k, 28, 28);
        $sub = [];
        foreach (self::SHIFTS as $s) {
            $c = array_merge(array_slice($c, $s), array_slice($c, 0, $s));
            $d = array_merge(array_slice($d, $s), array_slice($d, 0, $s));
            $cd = array_merge($c, $d);
            $sub[] = array_map(static fn ($p) => $cd[$p - 1], self::PC2);
        }
        $bb = self::bits($block);
        $x = array_map(static fn ($p) => $bb[$p - 1], self::IP);
        $l = array_slice($x, 0, 32);
        $r = array_slice($x, 32, 32);
        for ($round = 0; $round < 16; $round++) {
            $e = array_map(static fn ($p) => $r[$p - 1], self::E);
            $out = [];
            for ($s = 0; $s < 8; $s++) {
                $o = $s * 6;
                $v = [];
                for ($i = 0; $i < 6; $i++) {
                    $v[$i] = $e[$o + $i] ^ $sub[$round][$o + $i];
                }
                $row = ($v[0] << 1) | $v[5];
                $col = ($v[1] << 3) | ($v[2] << 2) | ($v[3] << 1) | $v[4];
                $n = self::S[$s][$row * 16 + $col];
                for ($i = 3; $i >= 0; $i--) {
                    $out[] = ($n >> $i) & 1;
                }
            }
            $f = array_map(static fn ($p) => $out[$p - 1], self::P);
            $nr = [];
            for ($i = 0; $i < 32; $i++) {
                $nr[$i] = $l[$i] ^ $f[$i];
            }
            $l = $r;
            $r = $nr;
        }
        $pre = array_merge($r, $l);
        $fin = array_map(static fn ($p) => $pre[$p - 1], self::FP);
        $res = '';
        for ($i = 0; $i < 8; $i++) {
            $b = 0;
            for ($j = 0; $j < 8; $j++) {
                $b = ($b << 1) | $fin[$i * 8 + $j];
            }
            $res .= chr($b);
        }
        return $res;
    }

    /** @return list<int> */
    private static function bits(string $bytes): array
    {
        $out = [];
        for ($i = 0; $i < 8; $i++) {
            $b = ord($bytes[$i]);
            for ($j = 7; $j >= 0; $j--) {
                $out[] = ($b >> $j) & 1;
            }
        }
        return $out;
    }
}
