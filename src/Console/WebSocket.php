<?php

declare(strict_types=1);

namespace App\Console;

/**
 * RFC 6455 framing for the console relay: the handshake checks and a frame parser with a size
 * cap. Used on both sides of the relay: frames from the browser must be masked, frames from
 * Proxmox must not be, and every frame sent to Proxmox is masked with a fresh key.
 */
final class WebSocket
{
    public const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

    public const OP_CONT = 0x0;
    public const OP_TEXT = 0x1;
    public const OP_BINARY = 0x2;
    public const OP_CLOSE = 0x8;
    public const OP_PING = 0x9;
    public const OP_PONG = 0xA;

    public static function accept(string $key): string
    {
        return base64_encode(sha1($key . self::GUID, true));
    }

    /** A Sec-WebSocket-Key is the base64 of 16 bytes. */
    public static function validKey(string $key): bool
    {
        $raw = base64_decode($key, true);
        return $raw !== false && strlen($raw) === 16 && base64_encode($raw) === $key;
    }

    public static function newKey(): string
    {
        return base64_encode(random_bytes(16));
    }

    public static function encode(int $opcode, string $payload, bool $mask, bool $fin = true): string
    {
        $len = strlen($payload);
        $head = chr(($fin ? 0x80 : 0) | ($opcode & 0x0F));
        $m = $mask ? 0x80 : 0;
        if ($len < 126) {
            $head .= chr($m | $len);
        } elseif ($len <= 0xFFFF) {
            $head .= chr($m | 126) . pack('n', $len);
        } else {
            $head .= chr($m | 127) . pack('J', $len);
        }
        if (!$mask) {
            return $head . $payload;
        }
        $key = random_bytes(4);
        return $head . $key . self::xorMask($payload, $key);
    }

    public static function close(int $code, string $reason, bool $mask): string
    {
        return self::encode(self::OP_CLOSE, pack('n', $code) . mb_strcut($reason, 0, 123, 'UTF-8'), $mask);
    }

    private static function xorMask(string $data, string $key): string
    {
        $len = strlen($data);
        if ($len === 0) {
            return '';
        }
        return $data ^ substr(str_repeat($key, intdiv($len, 4) + 1), 0, $len);
    }

    /**
     * Takes one complete frame off the front of $buffer.
     *
     * @return array{fin: bool, opcode: int, payload: string}|null|string null when more bytes are
     *         needed, a string naming the protocol violation when the frame must be refused
     */
    public static function parse(string &$buffer, bool $expectMasked, int $maxPayload): array|string|null
    {
        $have = strlen($buffer);
        if ($have < 2) {
            return null;
        }
        $b0 = ord($buffer[0]);
        $b1 = ord($buffer[1]);
        if (($b0 & 0x70) !== 0) {
            return 'reserved bits set';
        }
        $opcode = $b0 & 0x0F;
        if (!in_array($opcode, [self::OP_CONT, self::OP_TEXT, self::OP_BINARY, self::OP_CLOSE, self::OP_PING, self::OP_PONG], true)) {
            return 'unknown opcode';
        }
        $masked = ($b1 & 0x80) !== 0;
        if ($masked !== $expectMasked) {
            return $expectMasked ? 'unmasked client frame' : 'masked server frame';
        }
        $len = $b1 & 0x7F;
        $off = 2;
        if ($len === 126) {
            if ($have < 4) {
                return null;
            }
            $len = unpack('n', substr($buffer, 2, 2))[1];
            $off = 4;
        } elseif ($len === 127) {
            if ($have < 10) {
                return null;
            }
            $hi = unpack('N', substr($buffer, 2, 4))[1];
            if ($hi !== 0) {
                return 'frame too large';
            }
            $len = unpack('N', substr($buffer, 6, 4))[1];
            $off = 10;
        }
        if ($opcode >= 0x8 && ($len > 125 || ($b0 & 0x80) === 0)) {
            return 'bad control frame';
        }
        if ($len > $maxPayload) {
            return 'frame too large';
        }
        $key = '';
        if ($masked) {
            if ($have < $off + 4) {
                return null;
            }
            $key = substr($buffer, $off, 4);
            $off += 4;
        }
        if ($have < $off + $len) {
            return null;
        }
        $payload = substr($buffer, $off, $len);
        $buffer = (string) substr($buffer, $off + $len);
        return ['fin' => ($b0 & 0x80) !== 0, 'opcode' => $opcode, 'payload' => $masked ? self::xorMask($payload, $key) : $payload];
    }

    /**
     * Reads an HTTP head (request or response) off a stream, up to $max bytes and $timeout seconds.
     * Returns [head, rest] (rest: bytes that arrived after the blank line) or null.
     *
     * @param resource $stream
     * @return array{0: string, 1: string}|null
     */
    public static function readHead($stream, int $max, float $timeout): ?array
    {
        $buf = '';
        $deadline = microtime(true) + $timeout;
        while (($pos = strpos($buf, "\r\n\r\n")) === false) {
            if (strlen($buf) > $max) {
                return null;
            }
            $left = $deadline - microtime(true);
            if ($left <= 0) {
                return null;
            }
            $r = [$stream];
            $w = $e = null;
            $sec = (int) $left;
            if (@stream_select($r, $w, $e, $sec, (int) (($left - $sec) * 1e6)) < 1) {
                continue;
            }
            $chunk = @fread($stream, 4096);
            if ($chunk === false || ($chunk === '' && feof($stream))) {
                return null;
            }
            $buf .= $chunk;
        }
        if ($pos > $max) {
            return null;
        }
        return [substr($buf, 0, $pos), (string) substr($buf, $pos + 4)];
    }

    /**
     * Splits an HTTP head into its first line and lower-cased headers (a repeated header is
     * joined with ", ").
     *
     * @return array{0: string, 1: array<string, string>}
     */
    public static function headers(string $head): array
    {
        $lines = explode("\r\n", $head);
        $first = (string) array_shift($lines);
        $h = [];
        foreach ($lines as $line) {
            $p = strpos($line, ':');
            if ($p === false || $p === 0) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $p)));
            $value = trim(substr($line, $p + 1));
            $h[$name] = isset($h[$name]) ? $h[$name] . ', ' . $value : $value;
        }
        return [$first, $h];
    }

    /** Whether a comma-separated header holds $token (case-insensitive). */
    public static function hasToken(?string $header, string $token): bool
    {
        foreach (explode(',', (string) $header) as $t) {
            if (strcasecmp(trim($t), $token) === 0) {
                return true;
            }
        }
        return false;
    }
}
