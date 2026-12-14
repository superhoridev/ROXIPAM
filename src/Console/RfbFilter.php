<?php

declare(strict_types=1);

namespace App\Console;

/**
 * The browser's half of an RFB session after the handshake, message by message. Only what a
 * screen-and-keyboard viewer sends passes: pixel format, encodings, update requests, keys
 * (plain and QEMU extended), pointer (plain and extended buttons), clipboard text up to a cap, continuous updates, fences
 * and desktop resizing. XVP (message 250: shutdown, reboot, reset) is dropped, so the console
 * cannot be used for power actions even by a modified client. Anything else ends the session.
 */
final class RfbFilter
{
    public const MAX_CLIPBOARD = 262144;

    private string $buf = '';

    public int $dropped = 0;

    /**
     * Feeds bytes from the browser.
     *
     * @return array{0: string, 1: ?string} [bytes to forward, why the session must end or null]
     */
    public function feed(string $data): array
    {
        $this->buf .= $data;
        $out = '';
        while ($this->buf !== '') {
            $len = $this->messageLength();
            if (is_string($len)) {
                return [$out, $len];
            }
            if ($len === null || strlen($this->buf) < $len) {
                break;
            }
            $msg = substr($this->buf, 0, $len);
            $this->buf = (string) substr($this->buf, $len);
            if (ord($msg[0]) === 250) {
                $this->dropped++;
                continue;
            }
            $out .= $msg;
        }
        if (strlen($this->buf) > self::MAX_CLIPBOARD + 16) {
            return [$out, 'client message too large'];
        }
        return [$out, null];
    }

    /** Length of the message at the front of the buffer, null when more bytes are needed, or why it is refused. */
    private function messageLength(): int|string|null
    {
        $b = $this->buf;
        $n = strlen($b);
        $type = ord($b[0]);
        $need = static fn (int $k) => $n >= $k;
        switch ($type) {
            case 0:
                return 20;
            case 2:
                if (!$need(4)) {
                    return null;
                }
                $count = unpack('n', substr($b, 2, 2))[1];
                return $count > 256 ? 'too many encodings' : 4 + 4 * $count;
            case 3:
                return 10;
            case 4:
                return 8;
            case 5:
                if (!$need(2)) {
                    return null;
                }
                return (ord($b[1]) & 0x80) !== 0 ? 7 : 6;
            case 6:
                if (!$need(8)) {
                    return null;
                }
                $len = unpack('N', substr($b, 4, 4))[1];
                if ($len >= 0x80000000) {
                    $len = 0x100000000 - $len;
                }
                return $len > self::MAX_CLIPBOARD ? 'clipboard text too large' : 8 + $len;
            case 150:
                return 10;
            case 248:
                if (!$need(9)) {
                    return null;
                }
                $len = ord($b[8]);
                return $len > 64 ? 'fence payload too large' : 9 + $len;
            case 250:
                return 4;
            case 251:
                if (!$need(8)) {
                    return null;
                }
                $screens = ord($b[6]);
                return $screens > 16 ? 'too many screens' : 8 + 16 * $screens;
            case 255:
                if (!$need(2)) {
                    return null;
                }
                return ord($b[1]) === 0 ? 12 : 'QEMU client message ' . ord($b[1]) . ' is not relayed';
            default:
                return "RFB client message {$type} is not relayed";
        }
    }
}
