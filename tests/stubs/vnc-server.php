<?php

declare(strict_types=1);

/*
 * A stub VNC server for tests/virtualizor-console.php: plain TCP, like the VNC port QEMU opens
 * for a Virtualizor KVM VPS. RFB 3.8 with VNC Authentication under the password the Virtualizor
 * stub (tests/stubs/virtualizor-api.php) holds for --vpsid in its config file ("_vnc"), read at
 * each connection, so a password the stub has since rotated is refused. A 64x48 screen filled
 * with #ff2bd6, sent whole on each update request (incremental ones after 200 ms).
 *
 * Faults ("_vnc_faults" in the config): "frame_echo" sends the API key, its pass and the VNC
 * password in a message right after ServerInit; "split_echo" sends the API pass in two writes,
 * all but its last character first; "partial_echo" sends the API pass's first 12 characters
 * and then nothing more; "rfb_refuse" fails VNC authentication. The API key and pass are read
 * from "_vnc_creds" ({key, pass}) for the echo faults.
 * Every event goes to --log as one JSON line: conn, auth, msg (each client RFB message type and,
 * for keys, the keysym), close.
 *
 * Usage: php tests/stubs/vnc-server.php --listen=127.0.0.1:PORT --config=FILE --vpsid=ID --log=FILE
 */

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use App\Console\VncAuth;

$opt = getopt('', ['listen:', 'config:', 'vpsid:', 'log:']);
$listen = (string) ($opt['listen'] ?? '');
$config = (string) ($opt['config'] ?? '');
$vpsid = (string) ($opt['vpsid'] ?? '');
$logFile = (string) ($opt['log'] ?? '');
if ($listen === '' || $config === '' || $vpsid === '' || $logFile === '') {
    fwrite(STDERR, "usage: --listen --config --vpsid --log\n");
    exit(2);
}
$server = stream_socket_server("tcp://{$listen}", $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "cannot listen: {$errstr}\n");
    exit(1);
}
pcntl_async_signals(true);
pcntl_signal(SIGCHLD, SIG_IGN);
pcntl_signal(SIGTERM, static fn () => exit(0));

function vncLog(string $file, array $event): void
{
    file_put_contents($file, json_encode($event, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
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
    $cfg = json_decode((string) file_get_contents($config), true) ?: [];
    vncLog($logFile, ['event' => 'conn']);
    serve($c, (string) ($cfg['_vnc'][$vpsid]['password'] ?? ''), (array) ($cfg['_vnc_faults'] ?? []), (array) ($cfg['_vnc_creds'] ?? []), $logFile);
    exit(0);
}

function serve($c, string $password, array $faults, array $creds, string $logFile): void
{
    $read = static function (int $n) use ($c): ?string {
        $data = '';
        $deadline = microtime(true) + 30;
        while (strlen($data) < $n) {
            if (microtime(true) > $deadline) {
                return null;
            }
            $r = [$c];
            $w = $e = null;
            if (@stream_select($r, $w, $e, 1) < 1) {
                continue;
            }
            $chunk = @fread($c, $n - strlen($data));
            if ($chunk === false || ($chunk === '' && feof($c))) {
                return null;
            }
            $data .= $chunk;
        }
        return $data;
    };
    $send = static fn (string $bytes) => @fwrite($c, $bytes);

    $send("RFB 003.008\n");
    $v = $read(12);
    $send("\x01\x02");
    $choice = $read(1);
    $challenge = random_bytes(16);
    $send($challenge);
    $resp = $read(16);
    $good = $v === "RFB 003.008\n" && $choice === "\x02" && $resp === VncAuth::response($password, $challenge) && empty($faults['rfb_refuse']);
    vncLog($logFile, ['event' => 'auth', 'ok' => $good]);
    if (!$good) {
        $reason = 'Authentication failed';
        $send("\0\0\0\x01" . pack('N', strlen($reason)) . $reason);
        return;
    }
    $send("\0\0\0\0");
    if ($read(1) === null) {
        return;
    }
    $name = 'stub vps';
    $send(pack('nn', 64, 48) . pack('CCCCnnnCCC', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0) . "\0\0\0" . pack('N', strlen($name)) . $name);
    $key = (string) ($creds['key'] ?? '');
    $pass = (string) ($creds['pass'] ?? '');
    if (!empty($faults['frame_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . $key . ' ' . $pass . ' ' . $password);
    }
    if (!empty($faults['split_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . substr($pass, 0, -1));
        usleep(300000);
        $send(substr($pass, -1));
    }
    if (!empty($faults['partial_echo'])) {
        $send("\x03\x00\x00\x00\x00\x00\x00\x20" . substr($pass, 0, 12));
        sleep(6);
        return;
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
            vncLog($logFile, ['event' => 'msg', 'type' => 2]);
            if ($rest === null) {
                break;
            }
            continue;
        }
        if ($type === 6) {
            $hdr = $read(7);
            $l = $hdr === null ? 0 : unpack('N', substr($hdr, 3, 4))[1];
            if ($l > 0) {
                $read($l);
            }
            vncLog($logFile, ['event' => 'msg', 'type' => 6, 'len' => $l]);
            continue;
        }
        if ($len < 0) {
            vncLog($logFile, ['event' => 'msg', 'type' => $type, 'unknown' => true]);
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
        vncLog($logFile, $ev);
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
    vncLog($logFile, ['event' => 'close']);
}
