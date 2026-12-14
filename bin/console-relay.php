<?php

declare(strict_types=1);

/**
 * The console relay (docs/guides/proxmox.md and docs/guides/virtualizor.md, "Console"): carries a
 * Proxmox VM's console between the browser and Proxmox's vncwebsocket, and a Virtualizor VPS's
 * between the browser and its VNC server, so the console opens with a ROXIPAM session alone and
 * the API credentials stay on this server. Listens on a loopback port (CONSOLE_RELAY_LISTEN, default
 * 127.0.0.1:8095); nginx hands it /console-relay/ (deploy/nginx-console-relay.conf). One child
 * process per connection (App\Console\Relay), at most CONSOLE_RELAY_MAX_SESSIONS (default 20)
 * at a time. Runs as the web server's user, like the worker (systemd unit ipam-console-relay).
 *
 * Usage: php bin/console-relay.php [--listen=127.0.0.1:8095]
 */

require dirname(__DIR__) . '/bootstrap.php';

use App\Console\ProxmoxConsole;
use App\Console\Relay;
use App\Support\Database;
use App\Support\Setup;
use App\Support\Tenant;

foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--listen=')) {
        $_ENV['CONSOLE_RELAY_LISTEN'] = substr($arg, 9);
        putenv('CONSOLE_RELAY_LISTEN=' . substr($arg, 9));
    }
}

if (!function_exists('pcntl_fork') || !function_exists('posix_kill')) {
    fwrite(STDERR, "[console-relay] needs the pcntl and posix extensions of PHP's CLI\n");
    exit(1);
}
if (function_exists('posix_geteuid') && posix_geteuid() === 0 && getenv('CONSOLE_RELAY_ALLOW_ROOT') !== '1') {
    fwrite(STDERR, "[console-relay] refusing to run as root: run it as the web server's user (www-data), which can read PHP's sessions\n");
    exit(1);
}
$listen = ProxmoxConsole::listen();
if ($listen === null) {
    fwrite(STDERR, "[console-relay] turned off (CONSOLE_RELAY=off) or CONSOLE_RELAY_LISTEN is not a loopback host:port; exiting\n");
    exit(0);
}

Setup::cli('console-relay');
Tenant::clear();
Database::disconnect();

$server = @stream_socket_server("tcp://{$listen['host']}:{$listen['port']}", $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "[console-relay] cannot listen on {$listen['host']}:{$listen['port']}: {$errstr}\n");
    exit(1);
}
$max = max(1, min(500, (int) env('CONSOLE_RELAY_MAX_SESSIONS', 20)));
fwrite(STDERR, "[console-relay] listening on {$listen['host']}:{$listen['port']}, at most {$max} sessions\n");

$children = [];
$running = true;
pcntl_async_signals(true);
$stop = static function () use (&$running): void {
    $running = false;
};
pcntl_signal(SIGTERM, $stop);
pcntl_signal(SIGINT, $stop);

while ($running) {
    while (($pid = pcntl_waitpid(-1, $status, WNOHANG)) > 0) {
        unset($children[$pid]);
    }
    $r = [$server];
    $w = $e = null;
    if (@stream_select($r, $w, $e, 1) < 1) {
        continue;
    }
    $conn = @stream_socket_accept($server, 0);
    if ($conn === false) {
        continue;
    }
    if (count($children) >= $max) {
        @fwrite($conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 34\r\n\r\nToo many console sessions are open\n");
        fclose($conn);
        continue;
    }
    $pid = pcntl_fork();
    if ($pid === 0) {
        fclose($server);
        pcntl_signal(SIGTERM, static function (): void {
            Relay::$stopping = true;
        });
        pcntl_signal(SIGINT, SIG_IGN);
        Database::disconnect();
        (new Relay($conn))->handle();
        exit(0);
    }
    if ($pid > 0) {
        $children[$pid] = true;
    }
    fclose($conn);
}

fclose($server);
foreach (array_keys($children) as $pid) {
    posix_kill($pid, SIGTERM);
}
$deadline = microtime(true) + 5;
while ($children && microtime(true) < $deadline) {
    while (($pid = pcntl_waitpid(-1, $status, WNOHANG)) > 0) {
        unset($children[$pid]);
    }
    usleep(100000);
}
fwrite(STDERR, "[console-relay] stopped\n");
