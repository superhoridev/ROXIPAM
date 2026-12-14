<?php

declare(strict_types=1);

/*
 * A stub Proxmox VE console endpoint for tests/console-relay.php, over self-signed TLS on one
 * port, like pveproxy:
 *
 *   POST /api2/json/nodes/<node>/qemu/<vmid>/vncproxy   with the right token and an empty form
 *        or exactly "websocket=1" -> {port, ticket "PVEVNC:STUB…", password} (else 401 / 400);
 *        an LXC's termproxy with an empty form too (the Console button's privilege check)
 *   GET  /api2/json/nodes/<node>/qemu/<vmid>/vncwebsocket?port=&vncticket=   needs the token AND
 *        a ticket it issued for that guest and port, used once (a reused ticket is 401 "No
 *        ticket", like a ticket alone; the token alone is 400) -> 101, then an RFB 3.8 server with
 *        VNC Authentication under the one-time password, a 64x48 screen filled with #ff2bd6
 *        that it sends whole on each update request (incremental ones after 200 ms).
 *
 * Faults (state file, "faults"): "ws_echo" answers the upgrade with a 401 whose reason phrase,
 * headers and body echo the Authorization header and the ticket; "frame_echo" sends the token
 * and ticket in a websocket frame right after ServerInit; "huge_frame" announces a 64 MiB frame;
 * "rfb_refuse" fails VNC authentication; "split_echo" sends the token secret split over two
 * frames, all but its last character in the first; "partial_echo" sends the secret's first 12
 * characters and then nothing more.
 * Every event goes to the log as one JSON line: mint, ws (accepted or why not), auth, msg (each
 * client RFB message type and, for keys, the keysym), close.
 *
 * Usage: php tests/stubs/pve-console.php --listen=127.0.0.1:PORT --state=FILE --log=FILE
 *        --token='PVEAPIToken=user@realm!id=secret'
 */

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use App\Console\VncAuth;
use App\Console\WebSocket;

$opt = getopt('', ['listen:', 'state:', 'log:', 'token:']);
$listen = (string) ($opt['listen'] ?? '127.0.0.1:18006');
$stateFile = (string) ($opt['state'] ?? '');
$logFile = (string) ($opt['log'] ?? '');
$token = (string) ($opt['token'] ?? '');
if ($stateFile === '' || $logFile === '' || $token === '') {
    fwrite(STDERR, "usage: --listen --state --log --token\n");
    exit(2);
}
if (!is_file($stateFile)) {
    file_put_contents($stateFile, json_encode(['faults' => [], 'tickets' => []]));
}

$dir = sys_get_temp_dir() . '/pve-console-stub-' . getmypid();
@mkdir($dir);
$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$csr = openssl_csr_new(['commonName' => 'pve-stub.example.com'], $key, ['digest_alg' => 'sha256']);
$crt = openssl_csr_sign($csr, null, $key, 2, ['digest_alg' => 'sha256']);
openssl_x509_export($crt, $crtPem);
openssl_pkey_export($key, $keyPem);
file_put_contents("{$dir}/stub.pem", $crtPem . $keyPem);
$parent = getmypid();
register_shutdown_function(static function () use ($dir, $parent): void {
    if (getmypid() !== $parent) {
        return;
    }
    @unlink("{$dir}/stub.pem");
    @rmdir($dir);
});

$ctx = stream_context_create(['ssl' => ['local_cert' => "{$dir}/stub.pem", 'verify_peer' => false, 'allow_self_signed' => true]]);
$server = stream_socket_server("tcp://{$listen}", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "cannot listen: {$errstr}\n");
    exit(1);
}
pcntl_async_signals(true);
pcntl_signal(SIGCHLD, SIG_IGN);
pcntl_signal(SIGTERM, static fn () => exit(0));

function stubLog(string $file, array $event): void
{
    file_put_contents($file, json_encode($event, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
}

/** Read-modify-write of the state file under a lock. */
function stubState(string $file, ?callable $fn = null): array
{
    $h = fopen($file, 'c+');
    flock($h, LOCK_EX);
    $s = json_decode((string) stream_get_contents($h), true) ?: ['faults' => [], 'tickets' => []];
    if ($fn !== null) {
        $fn($s);
        ftruncate($h, 0);
        rewind($h);
        fwrite($h, json_encode($s, JSON_UNESCAPED_SLASHES));
    }
    flock($h, LOCK_UN);
    fclose($h);
    return $s;
}

function reply($c, int $status, string $reason, string $body, array $headers = []): void
{
    fwrite($c, "HTTP/1.1 {$status} {$reason}\r\nContent-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n"
        . implode('', array_map(static fn ($h) => $h . "\r\n", $headers)) . "\r\n" . $body);
}

while (true) {
    $c = @stream_socket_accept($server, -1);
    if ($c === false) {
        continue;
    }
    if (pcntl_fork() !== 0) {
        fclose($c);
        continue;
    }
    fclose($server);
    stream_set_blocking($c, true);
    if (@stream_socket_enable_crypto($c, true, STREAM_CRYPTO_METHOD_TLS_SERVER) !== true) {
        exit(0);
    }
    handle($c, $stateFile, $logFile, $token);
    exit(0);
}

function handle($c, string $stateFile, string $logFile, string $token): void
{
    $head = WebSocket::readHead($c, 16384, 10);
    if ($head === null) {
        return;
    }
    [$first, $h] = WebSocket::headers($head[0]);
    if (!preg_match('#^([A-Z]+) (\S+) HTTP/1\.1$#', $first, $m)) {
        reply($c, 400, 'Bad Request', '{}');
        return;
    }
    $method = $m[1];
    $url = parse_url($m[2]);
    $path = (string) ($url['path'] ?? '');
    parse_str((string) ($url['query'] ?? ''), $query);
    $auth = (string) ($h['authorization'] ?? '');
    $state = stubState($stateFile);
    $faults = $state['faults'] ?? [];

    if ($method === 'POST' && preg_match('#^/api2/json/nodes/([a-z0-9-]+)/(qemu|lxc)/(\d+)/(vncproxy|termproxy)$#', $path, $pm)) {
        $pm = [$pm[0], $pm[1], $pm[3], $pm[2] . '/' . $pm[4]];
        $body = $head[1];
        $len = (int) ($h['content-length'] ?? 0);
        while (strlen($body) < $len && !feof($c)) {
            $body .= (string) fread($c, $len - strlen($body));
        }
        if (!hash_equals($token, $auth)) {
            stubLog($logFile, ['event' => 'mint', 'ok' => false, 'why' => 'token']);
            reply($c, 401, 'authentication failure', '{"data":null}');
            return;
        }
        if (!in_array($body, ['websocket=1', ''], true) || ($body !== '' && $pm[3] !== 'qemu/vncproxy')) {
            stubLog($logFile, ['event' => 'mint', 'ok' => false, 'why' => 'form', 'form' => $body]);
            reply($c, 400, 'Parameter verification failed', '{"data":null}');
            return;
        }
        $ticket = 'PVEVNC:STUB' . strtoupper(bin2hex(random_bytes(12))) . '::' . base64_encode(random_bytes(24));
        $password = substr(strtr(base64_encode(random_bytes(9)), '+/', '!~'), 0, 8);
        $port = 5900 + random_int(0, 99);
        stubState($stateFile, static function (array &$s) use ($ticket, $password, $port, $pm): void {
            $s['tickets'][$ticket] = ['password' => $password, 'port' => $port, 'vmid' => $pm[2], 'used' => false];
        });
        stubLog($logFile, ['event' => 'mint', 'ok' => true, 'vmid' => $pm[2], 'call' => $pm[3], 'form' => $body, 'ticket' => $ticket]);
        reply($c, 200, 'OK', json_encode(['data' => ['port' => (string) $port, 'ticket' => $ticket, 'password' => $password, 'user' => 'roxipam@pve!console', 'cert' => '-----BEGIN CERTIFICATE-----', 'upid' => 'UPID:stub']]));
        return;
    }

    if ($method === 'GET' && preg_match('#^/api2/json/nodes/([a-z0-9-]+)/qemu/(\d+)/vncwebsocket$#', $path, $pm)) {
        $ticket = (string) ($query['vncticket'] ?? '');
        if (!empty($faults['ws_echo'])) {
            stubLog($logFile, ['event' => 'ws', 'ok' => false, 'why' => 'echo fault']);
            reply($c, 401, 'No ticket ' . $auth . ' ' . $ticket, json_encode(['echo' => $auth, 'ticket' => $ticket]), ['X-Echo: ' . $auth . ' ' . $ticket]);
            return;
        }
        if (!hash_equals($token, $auth)) {
            stubLog($logFile, ['event' => 'ws', 'ok' => false, 'why' => $auth === '' ? 'no token' : 'bad token']);
            reply($c, 401, 'No ticket', '{"data":null}');
            return;
        }
        $t = $state['tickets'][$ticket] ?? null;
        if ($ticket === '') {
            stubLog($logFile, ['event' => 'ws', 'ok' => false, 'why' => 'token only']);
            reply($c, 400, 'Parameter verification failed', '{"data":null}');
            return;
        }
        if ($t === null || $t['used'] || $t['vmid'] !== $pm[2] || (string) $t['port'] !== (string) ($query['port'] ?? '')) {
            stubLog($logFile, ['event' => 'ws', 'ok' => false, 'why' => $t === null ? 'unknown ticket' : ($t['used'] ? 'ticket reused' : 'wrong guest or port')]);
            reply($c, 401, 'No ticket', '{"data":null}');
            return;
        }
        stubState($stateFile, static function (array &$s) use ($ticket): void {
            $s['tickets'][$ticket]['used'] = true;
        });
        if (!WebSocket::hasToken($h['upgrade'] ?? null, 'websocket') || !WebSocket::validKey($h['sec-websocket-key'] ?? '') || !WebSocket::hasToken($h['sec-websocket-protocol'] ?? null, 'binary')) {
            stubLog($logFile, ['event' => 'ws', 'ok' => false, 'why' => 'not a binary websocket upgrade']);
            reply($c, 400, 'Bad Request', '{}');
            return;
        }
        fwrite($c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
            . WebSocket::accept($h['sec-websocket-key']) . "\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
        stubLog($logFile, ['event' => 'ws', 'ok' => true, 'vmid' => $pm[2]]);
        rfb($c, $head[1], (string) $t['password'], $faults, $logFile, $auth, $ticket);
        return;
    }

    stubLog($logFile, ['event' => 'other', 'method' => $method, 'path' => $path]);
    reply($c, 501, 'Not Implemented', '{"data":null}');
}

function rfb($c, string $in, string $password, array $faults, string $logFile, string $auth, string $ticket): void
{
    $data = '';
    $send = static fn (string $bytes) => fwrite($c, WebSocket::encode(WebSocket::OP_BINARY, $bytes, false));
    $read = static function (int $n) use ($c, &$in, &$data): ?string {
        $deadline = microtime(true) + 30;
        while (strlen($data) < $n) {
            while (is_array($f = WebSocket::parse($in, true, 1 << 24))) {
                if ($f['opcode'] === WebSocket::OP_CLOSE) {
                    return null;
                }
                if (in_array($f['opcode'], [WebSocket::OP_BINARY, WebSocket::OP_CONT], true)) {
                    $data .= $f['payload'];
                }
            }
            if (is_string($f)) {
                return null;
            }
            if (strlen($data) >= $n) {
                break;
            }
            if (microtime(true) > $deadline) {
                return null;
            }
            stream_set_blocking($c, false);
            $chunk = @fread($c, 65536);
            stream_set_blocking($c, true);
            if ($chunk === false || ($chunk === '' && feof($c))) {
                return null;
            }
            if ($chunk !== '') {
                $in .= $chunk;
                continue;
            }
            $r = [$c];
            $w = $e = null;
            @stream_select($r, $w, $e, 1);
        }
        $out = substr($data, 0, $n);
        $data = (string) substr($data, $n);
        return $out;
    };

    $send("RFB 003.008\n");
    $v = $read(12);
    $send("\x01\x02");
    $choice = $read(1);
    $challenge = random_bytes(16);
    $send($challenge);
    $resp = $read(16);
    $good = $v === "RFB 003.008\n" && $choice === "\x02" && $resp === VncAuth::response($password, $challenge) && empty($faults['rfb_refuse']);
    stubLog($logFile, ['event' => 'auth', 'ok' => $good]);
    if (!$good) {
        $reason = 'Authentication failed';
        $send("\0\0\0\x01" . pack('N', strlen($reason)) . $reason);
        return;
    }
    $send("\0\0\0\0");
    if ($read(1) === null) {
        return;
    }
    $name = 'stub vm';
    $send(pack('nn', 64, 48) . pack('CCCCnnnCCC', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0) . "\0\0\0" . pack('N', strlen($name)) . $name);
    if (!empty($faults['frame_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . $auth . ' ' . $ticket);
    }
    $sec = substr($auth, strrpos($auth, '=') + 1);
    if (!empty($faults['split_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . substr($sec, 0, -1));
        usleep(300000);
        $send(substr($sec, -1));
    }
    if (!empty($faults['partial_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . substr($sec, 0, 12));
        sleep(6);
        return;
    }
    if (!empty($faults['huge_frame'])) {
        fwrite($c, "\x82\x7f" . pack('J', 64 * 1048576));
    }
    $pixel = "\xd6\x2b\xff\x00";
    while (($t = $read(1)) !== null) {
        $type = ord($t);
        $len = match ($type) { 0 => 19, 3 => 9, 4 => 7, 5 => 5, 150 => 9, 255 => 11, default => -1 };
        if ($type === 5) {
            $mask = $read(1);
            if ($mask === null) {
                break;
            }
            $len = (ord($mask) & 0x80) !== 0 ? 5 : 4;
        }
        if ($type === 2) {
            $n = $read(3);
            $rest = $n === null ? null : $read(4 * unpack('n', substr($n, 1, 2))[1]);
            stubLog($logFile, ['event' => 'msg', 'type' => 2]);
            if ($rest === null) {
                break;
            }
            continue;
        }
        if ($type === 6) {
            $hdr = $read(7);
            $l = $hdr === null ? 0 : unpack('N', substr($hdr, 3, 4))[1];
            $read($l);
            stubLog($logFile, ['event' => 'msg', 'type' => 6, 'len' => $l]);
            continue;
        }
        if ($len < 0) {
            stubLog($logFile, ['event' => 'msg', 'type' => $type, 'unknown' => true]);
            break;
        }
        $body = $read($len);
        if ($body === null) {
            break;
        }
        $ev = ['event' => 'msg', 'type' => $type];
        if ($type === 4) {
            $ev['down'] = ord($body[0]);
            $ev['keysym'] = unpack('N', substr($body, 3, 4))[1];
        }
        stubLog($logFile, $ev);
        if ($type === 0 && ord($body[13]) === 0 && ord($body[15]) === 16) {
            $pixel = "\xff\x2b\xd6\x00";
        }
        if ($type === 3) {
            if (ord($body[0]) !== 0) {
                usleep(200000);
            }
            $send("\x00\x00" . pack('n', 1) . pack('nnnnN', 0, 0, 64, 48, 0) . str_repeat($pixel, 64 * 48));
        }
    }
    stubLog($logFile, ['event' => 'close']);
}
