<?php

declare(strict_types=1);

use App\Console\WebSocket;

/**
 * A minimal websocket + RFB 3.8 client, as a browser behind nginx looks to the console relay
 * (tests/console-relay.php, tests/virtualizor-console.php).
 */
final class WsClient
{
    public string $in = '';
    public string $data = '';
    public ?array $closed = null;
    public string $all = '';

    /** @param resource $s */
    public function __construct(public $s, string $rest)
    {
        $this->in = $rest;
    }

    public function send(string $bytes, int $op = WebSocket::OP_BINARY, bool $mask = true): void
    {
        @fwrite($this->s, WebSocket::encode($op, $bytes, $mask));
    }

    /** Pumps frames for up to $secs, until $n data bytes are buffered or the socket closes. */
    public function pump(float $secs, int $n = PHP_INT_MAX): void
    {
        $deadline = microtime(true) + $secs;
        while ($this->closed === null && strlen($this->data) < $n && microtime(true) < $deadline) {
            while (is_array($f = WebSocket::parse($this->in, false, 1 << 26))) {
                $this->all .= $f['payload'];
                if ($f['opcode'] === WebSocket::OP_CLOSE) {
                    $this->closed = ['code' => strlen($f['payload']) >= 2 ? unpack('n', $f['payload'])[1] : 1005, 'reason' => (string) substr($f['payload'], 2)];
                    return;
                }
                if ($f['opcode'] === WebSocket::OP_BINARY) {
                    $this->data .= $f['payload'];
                }
            }
            if (strlen($this->data) >= $n) {
                return;
            }
            $r = [$this->s];
            $w = $e = null;
            if (@stream_select($r, $w, $e, 0, 200000) > 0) {
                $c = @fread($this->s, 65536);
                if ($c === false || ($c === '' && feof($this->s))) {
                    $this->closed = ['code' => 1006, 'reason' => 'eof'];
                    return;
                }
                $this->in .= $c;
            }
        }
    }

    public function take(int $n, float $secs = 10): ?string
    {
        $this->pump($secs, $n);
        if (strlen($this->data) < $n) {
            return null;
        }
        $out = substr($this->data, 0, $n);
        $this->data = (string) substr($this->data, $n);
        return $out;
    }

    /** The RFB 3.8 client handshake against the relay; returns ServerInit's name or null. */
    public function rfb(): ?string
    {
        if ($this->take(12) !== "RFB 003.008\n") {
            return null;
        }
        $this->send("RFB 003.008\n");
        if ($this->take(2) !== "\x01\x01") {
            return null;
        }
        $this->send("\x01");
        if ($this->take(4) !== "\0\0\0\0") {
            return null;
        }
        $this->send("\x01");
        $init = $this->take(24);
        if ($init === null) {
            return null;
        }
        $len = unpack('N', substr($init, 20, 4))[1];
        return $this->take($len);
    }

    public function close(): void
    {
        @fwrite($this->s, WebSocket::close(1000, '', true));
        usleep(300000);
        @fclose($this->s);
    }
}
