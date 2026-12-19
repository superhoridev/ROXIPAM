<?php

declare(strict_types=1);

/*
 * A fake SMTP server for the mail checks: it never relays anything, it writes what it receives.
 *
 *   php tests/stubs/smtp-sink.php --listen=127.0.0.1:2525 --dir=/tmp/sink [--mode=plain|starttls|tls]
 *        [--cert=cert.pem --key=key.pem] [--user=u --pass=p]
 *
 * --mode: plain (no TLS offered), starttls (offers STARTTLS; AUTH only after it), tls (TLS from the
 * first byte). Each accepted message is <dir>/msg-<n>.eml with <dir>/msg-<n>.json beside it
 * (envelope, whether it came over TLS, the user that signed in). Every command line goes to
 * <dir>/session.log. The behaviour of the next connection is read from <dir>/behaviour:
 *
 *   ok            a normal server
 *   auth-echo     refuses AUTH with a 535 that echoes the username, the password and their base64
 *   reject-from   refuses MAIL FROM with 550
 *   reject-rcpt   refuses RCPT TO with 550
 *   reject-data   refuses the message after DATA with 554
 *   drip          sends the greeting one byte per second, forever
 *   hang          accepts the connection and never says anything
 *   close         closes the connection right after accepting it
 *   no-starttls   does not offer STARTTLS (starttls mode)
 *   tls-stall     answers STARTTLS after 3.5 seconds, then never negotiates TLS (starttls mode)
 *
 * One process per connection (pcntl_fork), so a hanging client never blocks the next one.
 */

$opt = getopt('', ['listen:', 'dir:', 'mode::', 'cert::', 'key::', 'user::', 'pass::']);
$listen = (string) ($opt['listen'] ?? '127.0.0.1:2525');
$dir = (string) ($opt['dir'] ?? sys_get_temp_dir() . '/smtp-sink');
$mode = (string) ($opt['mode'] ?? 'plain');
$user = (string) ($opt['user'] ?? '');
$pass = (string) ($opt['pass'] ?? '');
@mkdir($dir, 0700, true);

$ctx = stream_context_create(['ssl' => [
    'local_cert' => (string) ($opt['cert'] ?? ''),
    'local_pk' => (string) ($opt['key'] ?? ''),
    'verify_peer' => false,
    'allow_self_signed' => true,
]]);
$server = stream_socket_server('tcp://' . $listen, $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "smtp-sink: cannot listen on {$listen}: {$errstr}\n");
    exit(1);
}
pcntl_signal(SIGCHLD, SIG_IGN);

$log = static function (string $line) use ($dir): void {
    file_put_contents($dir . '/session.log', date('H:i:s') . ' ' . $line . "\n", FILE_APPEND | LOCK_EX);
};

while (true) {
    $c = @stream_socket_accept($server, 3600);
    if ($c === false) {
        continue;
    }
    $pid = pcntl_fork();
    if ($pid !== 0) {
        fclose($c);
        continue;
    }
    fclose($server);
    $behaviour = trim((string) @file_get_contents($dir . '/behaviour')) ?: 'ok';
    $log("connect behaviour={$behaviour} mode={$mode}");
    stream_set_timeout($c, 30);
    $tls = false;
    if ($mode === 'tls') {
        stream_set_blocking($c, true);
        if (!@stream_socket_enable_crypto($c, true, STREAM_CRYPTO_METHOD_TLS_SERVER)) {
            $log('implicit TLS handshake failed');
            exit(0);
        }
        $tls = true;
    }
    if ($behaviour === 'close') {
        fclose($c);
        exit(0);
    }
    if ($behaviour === 'hang') {
        sleep(120);
        exit(0);
    }
    if ($behaviour === 'drip') {
        foreach (str_split("220 sink.example.com ESMTP slow\r\n") as $ch) {
            if (@fwrite($c, $ch) === false || feof($c)) {
                exit(0);
            }
            sleep(1);
        }
        sleep(120);
        exit(0);
    }
    $say = static function (string $line) use ($c): void {
        fwrite($c, $line . "\r\n");
    };
    $say('220 sink.example.com ESMTP fake');
    $authed = '';
    $from = '';
    $rcpt = [];
    $ehlo = static function () use ($say, $mode, &$tls, $behaviour): void {
        $lines = ['sink.example.com', '8BITMIME', 'SIZE 10485760'];
        if ($mode === 'starttls' && !$tls && $behaviour !== 'no-starttls') {
            $lines[] = 'STARTTLS';
        }
        if ($mode !== 'starttls' || $tls) {
            $lines[] = 'AUTH PLAIN LOGIN';
        }
        foreach ($lines as $i => $l) {
            $say('250' . ($i === count($lines) - 1 ? ' ' : '-') . $l);
        }
    };
    $readLine = static function () use ($c): ?string {
        $line = fgets($c, 8192);
        return $line === false ? null : rtrim($line, "\r\n");
    };
    $authCheck = static function (string $u, string $p) use ($say, $user, $pass, $behaviour, &$authed, $log): void {
        if ($behaviour === 'auth-echo') {
            $say('535 5.7.8 Authentication failed for ' . $u . ' using ' . $p . ' (' . base64_encode($u) . ' ' . base64_encode($p) . ' ' . base64_encode("\0{$u}\0{$p}") . ')');
            $log('auth refused (echo)');
            return;
        }
        if ($u === $user && $p === $pass) {
            $authed = $u;
            $say('235 2.7.0 Authentication successful');
            $log('auth ok');
            return;
        }
        $say('535 5.7.8 Authentication credentials invalid');
        $log('auth refused');
    };
    while (($line = $readLine()) !== null) {
        $cmd = strtoupper(substr($line, 0, 4));
        $log('C: ' . (str_starts_with(strtoupper($line), 'AUTH') ? 'AUTH ...' : (preg_match('/^[A-Za-z0-9+\/=]+$/', $line) ? '<base64>' : $line)));
        if ($cmd === 'EHLO') {
            $ehlo();
        } elseif ($cmd === 'HELO') {
            $say('250 sink.example.com');
        } elseif (strtoupper($line) === 'STARTTLS') {
            if ($mode !== 'starttls' || $tls || $behaviour === 'no-starttls') {
                $say('502 5.5.1 STARTTLS not offered');
                continue;
            }
            if ($behaviour === 'tls-stall') {
                usleep(3_500_000);
                $say('220 2.0.0 Ready to start TLS');
                sleep(120);
                exit(0);
            }
            $say('220 2.0.0 Ready to start TLS');
            if (!@stream_socket_enable_crypto($c, true, STREAM_CRYPTO_METHOD_TLS_SERVER)) {
                $log('STARTTLS handshake failed');
                exit(0);
            }
            $tls = true;
        } elseif ($cmd === 'AUTH') {
            if ($mode === 'starttls' && !$tls) {
                $say('530 5.7.0 Must issue a STARTTLS command first');
                continue;
            }
            $parts = explode(' ', $line);
            $mech = strtoupper($parts[1] ?? '');
            if ($mech === 'PLAIN') {
                $blob = $parts[2] ?? null;
                if ($blob === null) {
                    $say('334 ');
                    $blob = (string) $readLine();
                }
                $dec = explode("\0", (string) base64_decode($blob));
                $authCheck($dec[1] ?? '', $dec[2] ?? '');
            } elseif ($mech === 'LOGIN') {
                $say('334 VXNlcm5hbWU6');
                $u = (string) base64_decode((string) $readLine());
                $say('334 UGFzc3dvcmQ6');
                $p = (string) base64_decode((string) $readLine());
                $authCheck($u, $p);
            } else {
                $say('504 5.5.4 Unrecognized authentication type');
            }
        } elseif ($cmd === 'MAIL') {
            if ($user !== '' && $authed === '') {
                $say('530 5.7.0 Authentication required');
                continue;
            }
            if ($behaviour === 'reject-from') {
                $say('550 5.7.1 Sender address rejected: not owned by user');
                continue;
            }
            preg_match('/<([^>]*)>/', $line, $m);
            $from = $m[1] ?? '';
            $rcpt = [];
            $say('250 2.1.0 Ok');
        } elseif ($cmd === 'RCPT') {
            if ($behaviour === 'reject-rcpt') {
                $say('550 5.1.1 Recipient address rejected: user unknown');
                continue;
            }
            preg_match('/<([^>]*)>/', $line, $m);
            $rcpt[] = $m[1] ?? '';
            $say('250 2.1.5 Ok');
        } elseif ($cmd === 'DATA') {
            $say('354 End data with <CR><LF>.<CR><LF>');
            $data = '';
            while (($l = $readLine()) !== null && $l !== '.') {
                $data .= (str_starts_with($l, '..') ? substr($l, 1) : $l) . "\r\n";
            }
            if ($behaviour === 'reject-data') {
                $say('554 5.7.1 Message rejected as spam');
                continue;
            }
            $n = count(glob($dir . '/msg-*.eml') ?: []) + 1;
            file_put_contents("{$dir}/msg-{$n}.eml", $data);
            file_put_contents("{$dir}/msg-{$n}.json", json_encode(['from' => $from, 'rcpt' => $rcpt, 'tls' => $tls, 'auth' => $authed]));
            $say("250 2.0.0 Ok: queued as SINK{$n}");
            $log("stored msg-{$n}");
        } elseif ($cmd === 'RSET') {
            $say('250 2.0.0 Ok');
        } elseif ($cmd === 'NOOP') {
            $say('250 2.0.0 Ok');
        } elseif ($cmd === 'QUIT') {
            $say('221 2.0.0 Bye');
            break;
        } else {
            $say('502 5.5.2 Error: command not recognized');
        }
    }
    @fclose($c);
    exit(0);
}
