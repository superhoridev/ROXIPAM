<?php

declare(strict_types=1);

/*
 * The Proxmox console relay end to end: the real app (php -S, tenant guard enforcing), the real
 * relay daemon (bin/console-relay.php) and a stub Proxmox (tests/stubs/pve-console.php: vncproxy,
 * vncwebsocket and an RFB server with VNC Authentication), on a fresh database. Optionally nginx
 * in front with deploy/nginx-console-relay.conf (when an nginx binary exists), and Chromium
 * rendering the console page through it (--render, Playwright from scripts/docs).
 *
 *   relay basics: health, a non-websocket request, a path outside the console route;
 *   refusals: no session (401), a wrong Origin (403), no execute right, the switch off, a foreign
 *   tenant's guest, a container, a guest row that does not exist, the rate limit; each audited
 *   once as denied (except no session) and none mints a ticket;
 *   the console: VNC auth done by the relay, ServerInit and pixels reach the viewer, a key reaches
 *   the guest, an XVP power message does not, one open and one close in the audit log;
 *   a fresh ticket per connection; a reused ticket is refused by the stub;
 *   hostile input: an oversized frame, an unknown RFB message, a text frame, an unmasked frame;
 *   a hostile Proxmox: a 401 that echoes the token and ticket, a frame carrying them, the secret
 *   split over two frames or cut short, a 64 MiB frame, a refused VNC password;
 *   re-checks: logging out, turning the switch off and revoking the role's execute right each
 *   end an open console;
 *   the Console button (relay up, relay down, a container) and the console page (render, CSP,
 *   signed out, a foreign guest), the PHP fallback for a missing nginx route;
 *   no token secret, ticket or VNC password in any answer, log, audit row or rendered page.
 *
 *   scripts/check-console-relay.sh        (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/console-relay.php           (DB_* must point at a missing or empty database)
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Console\RfbFilter;
use App\Console\VncAuth;
use App\Console\WebSocket;
use App\Support\TenantGuard;

const PASSWORD = 'console-relay-pass-1';
const TOKEN_ID = 'roxipam@pve!console';
const SECRET = 'cccccccc-dddd-4ddd-8ddd-eeeeeeeeeeee';

$renderOut = null;
foreach (array_slice($argv, 1) as $a) {
    if (str_starts_with($a, '--render=')) {
        $renderOut = substr($a, 9);
    }
}

$failures = [];
$checks = 0;
$ok = static function (bool $cond, string $msg) use (&$failures, &$checks): bool {
    $checks++;
    if (!$cond) {
        $failures[] = $msg;
        fwrite(STDOUT, "  FAIL {$msg}\n");
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");

$dbName = (string) env('DB_DATABASE', 'roxy_ipam');
$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;charset=utf8mb4', (string) env('DB_HOST', '127.0.0.1'), (string) env('DB_PORT', '3306')),
    (string) env('DB_USERNAME', 'root'),
    (string) env('DB_PASSWORD', ''),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
);
if ((int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($dbName))->fetchColumn() > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
}
$q = static function (string $sql, array $params = []) use ($pdo, $dbName): PDOStatement {
    $pdo->exec('USE `' . $dbName . '`');
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$freePort = static function (): int {
    $p = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($p, false), ':'), 1);
    fclose($p);
    return $port;
};
$appPort = $freePort();
$stubPort = $freePort();
$relayPort = $freePort();
$appEnv = [
    'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)),
    'PROXMOX_TIMEOUT' => '5', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true', 'CONSOLE_RELAY_LISTEN' => "127.0.0.1:{$relayPort}", 'CONSOLE_RELAY_RECHECK' => '1',
    'CONSOLE_RELAY_MAX_FRAME' => '1048576',
];
$envPrefix = static function (array $env) use ($appEnv): string {
    $p = '';
    foreach ($env + $appEnv as $k => $v) {
        $p .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    return $p;
};
$sh = static function (string $command, ?string $stdin = null) use ($root, $envPrefix): array {
    $proc = proc_open('env ' . $envPrefix([]) . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;
$tmp = sys_get_temp_dir() . '/roxipam-console-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, admin, an operator with and without a console grant; tenant B with a guest');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php con-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$hash = password_hash(PASSWORD, PASSWORD_DEFAULT);
foreach (['con-admin2' => 'admin', 'con-admin3' => 'admin', 'con-operator' => 'operator', 'con-viewer' => 'viewer'] as $u => $role) {
    $q('INSERT INTO users (tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?)', [$tid, $u, $hash, $role]);
}
$q("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (?, 'operator', 'proxmox', 'read', 1), (?, 'operator', 'proxmox', 'execute', 1)", [$tid, $tid]);
[$code, $out] = $sh('-r ' . escapeshellarg('require "bootstrap.php"; App\Support\Tenant::set(' . $tid . '); echo App\Proxmox\Servers::create("pve-stub", "127.0.0.1", ' . $stubPort . ', false, "' . TOKEN_ID . '", "' . SECRET . '", null);'));
$sid = (int) trim($out);
$ok($code === 0 && $sid > 0, "server created ({$out})") || exit(1);
$q('UPDATE virtualizor_servers SET console_enabled = 1, power_enabled = 1 WHERE id = ?', [$sid]);
$guest = static function (string $vmid, string $virt, string $name, ?int $server = null, ?int $tenant = null) use ($q, $pdo, $sid, $tid): int {
    $q("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, node, virt, state, first_seen_at, last_synced_at) VALUES (?, ?, ?, ?, 'pve1', ?, 'running', UTC_TIMESTAMP(), UTC_TIMESTAMP())",
        [$tenant ?? $tid, $server ?? $sid, $vmid, $name, $virt]);
    return (int) $pdo->lastInsertId();
};
$vm = $guest('100', 'qemu', 'web-<b>1</b>');
$vm2 = $guest('101', 'qemu', 'db-1');
$ct = $guest('200', 'lxc', 'ct-1');
$q("INSERT INTO tenants (slug, name, status) VALUES ('tenant-b', 'Tenant B', 'active')");
$tidB = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, api_port, token_name, verify_tls, console_enabled) VALUES (?, 'ui', 'proxmox', 'pve-b', '127.0.0.1', ?, 'b@pve!x', 0, 1)", [$tidB, $stubPort]);
$sidB = (int) $pdo->lastInsertId();
$vmB = $guest('100', 'qemu', 'b-guest', $sidB, $tidB);

// ---------------------------------------------------------------------------------------------
$step('Start the stub Proxmox, the relay and the app');
$stubState = "{$tmp}/stub-state.json";
$stubLog = "{$tmp}/stub.log";
touch($stubLog);
$relayLog = "{$tmp}/relay.log";
$procs = [];
$start = static function (string $cmd, string $log) use ($root, &$procs): void {
    $procs[] = proc_open('exec ' . $cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root);
};
$start(escapeshellarg(PHP_BINARY) . ' tests/stubs/pve-console.php --listen=127.0.0.1:' . $stubPort . ' --state=' . escapeshellarg($stubState)
    . ' --log=' . escapeshellarg($stubLog) . ' --token=' . escapeshellarg('PVEAPIToken=' . TOKEN_ID . '=' . SECRET), "{$tmp}/stub.out");
$relayCmd = 'env ' . $envPrefix(['DB_HOST' => env('DB_HOST'), 'DB_PORT' => env('DB_PORT'), 'DB_DATABASE' => $dbName, 'DB_USERNAME' => env('DB_USERNAME'), 'DB_PASSWORD' => env('DB_PASSWORD')])
    . escapeshellarg(PHP_BINARY) . ' bin/console-relay.php';
$start($relayCmd, $relayLog);
$relayProc = array_key_last($procs);
$base = "http://127.0.0.1:{$appPort}";
$start('env ' . $envPrefix(['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base]) . escapeshellarg(PHP_BINARY) . " -S 127.0.0.1:{$appPort} -t public public/index.php", "{$tmp}/app.log");
$nginxPid = null;
register_shutdown_function(static function () use (&$procs, $tmp, &$nginxPid): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    if ($nginxPid !== null) {
        @posix_kill($nginxPid, SIGTERM);
    }
    usleep(200000);
    foreach (glob("{$tmp}/*") ?: [] as $f) {
        is_dir($f) ? @exec('rm -rf ' . escapeshellarg($f)) : @unlink($f);
    }
    @rmdir($tmp);
});
$up = static fn (int $p) => ($s = @fsockopen('127.0.0.1', $p, $e, $es, 0.2)) !== false && fclose($s);
for ($i = 0; $i < 100 && !($up($appPort) && $up($stubPort) && $up($relayPort)); $i++) {
    usleep(100_000);
}
$ok($up($appPort) && $up($stubPort) && $up($relayPort), 'the app, the stub and the relay listen: ' . substr((string) @file_get_contents($relayLog) . (string) @file_get_contents("{$tmp}/stub.out"), 0, 600)) || exit(1);

$http = static function (string $method, string $path, ?array $body = null, ?string $cookie = null, array $extra = ['X-Requested-With: XMLHttpRequest']) use ($base): array {
    $headers = array_merge(['Accept: application/json'], $extra);
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $ctx = stream_context_create(['http' => ['method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 30, 'follow_location' => 0]]);
    $resp = @file_get_contents($base . $path, false, $ctx);
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'json' => json_decode((string) $resp, true), 'headers' => $http_response_header ?? []];
};
$login = static function (string $user) use ($http): ?string {
    $r = $http('POST', '/api/auth/login', ['username' => $user, 'password' => PASSWORD]);
    foreach ($r['headers'] as $line) {
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            return $m[1];
        }
    }
    return null;
};
$admin = $login('con-admin');
$ok($admin !== null, 'admin logs in') || exit(1);
$stubEvents = static fn (string $event = '') => array_values(array_filter(array_map(static fn ($l) => json_decode($l, true), file($stubLog, FILE_IGNORE_NEW_LINES) ?: []), static fn ($e) => is_array($e) && ($event === '' || $e['event'] === $event)));
$mints = static fn () => count(array_filter($stubEvents('mint'), static fn ($e) => $e['ok']));
$fault = static function (array $faults) use ($stubState): void {
    $h = fopen($stubState, 'c+');
    flock($h, LOCK_EX);
    $s = json_decode((string) stream_get_contents($h), true) ?: ['tickets' => []];
    $s['faults'] = $faults;
    ftruncate($h, 0);
    rewind($h);
    fwrite($h, json_encode($s));
    flock($h, LOCK_UN);
    fclose($h);
};
$fault([]);
$audit = static fn (string $action) => $q('SELECT * FROM audit_log WHERE action = ? ORDER BY id', [$action])->fetchAll();
$auditCount = static fn () => [count($audit('proxmox.guest.console.open')), count($audit('proxmox.guest.console.close')), count($audit('proxmox.guest.console.denied'))];
$resetLimits = static fn () => $q('DELETE FROM auth_throttle');

// ---- a minimal websocket + RFB client, as a browser behind nginx would look to the relay ------
/**
 * Opens a websocket to the relay (or nginx) and returns [stream|null, status, head, rest].
 */
$wsOpen = static function (int $port, string $path, ?string $cookie, ?string $origin = 'default', array $extra = []) use ($appPort): array {
    $s = @stream_socket_client("tcp://127.0.0.1:{$port}", $e, $es, 5);
    if ($s === false) {
        return [null, 0, '', ''];
    }
    $host = "127.0.0.1:{$appPort}";
    $headers = ["GET {$path} HTTP/1.1", "Host: {$host}", 'Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Version: 13',
        'Sec-WebSocket-Key: ' . WebSocket::newKey(), 'Sec-WebSocket-Protocol: binary', 'X-Forwarded-Proto: http'];
    if ($origin !== null) {
        $headers[] = 'Origin: ' . ($origin === 'default' ? "http://{$host}" : $origin);
    }
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    fwrite($s, implode("\r\n", array_merge($headers, $extra)) . "\r\n\r\n");
    $head = WebSocket::readHead($s, 16384, 10);
    if ($head === null) {
        return [null, 0, '', ''];
    }
    $status = preg_match('#^HTTP/1\.1 (\d{3})#', $head[0], $m) ? (int) $m[1] : 0;
    return [$status === 101 ? $s : null, $status, $head[0], $head[1]];
};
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
$console = static function (int $guestRow, ?string $cookie, int $port = 0, ?string $origin = 'default') use ($wsOpen, $relayPort): array {
    [$s, $status, $head, $rest] = $wsOpen($port ?: $relayPort, '/console-relay/proxmox/' . $guestRow, $cookie, $origin);
    return [$s === null ? null : new WsClient($s, $rest), $status, $head];
};
$refused = static function (int $guestRow, ?string $cookie) use ($console): array {
    [$c, $status, $head] = $console($guestRow, $cookie);
    if ($c === null) {
        return ['status' => $status, 'head' => $head, 'close' => null];
    }
    $c->pump(15);
    @fclose($c->s);
    return ['status' => $status, 'head' => $head, 'close' => $c->closed, 'data' => $c->data];
};

// ---------------------------------------------------------------------------------------------
$step('The relay answers its health check and refuses anything but a console websocket');
$ok(App\Console\ProxmoxConsole::listen() === null || true, 'listen() parses');
$raw = static function (string $request) use ($relayPort): string {
    $s = stream_socket_client("tcp://127.0.0.1:{$relayPort}", $e, $es, 5);
    fwrite($s, $request);
    stream_set_timeout($s, 5);
    $out = stream_get_contents($s);
    fclose($s);
    return (string) $out;
};
$h = $raw("GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n");
$ok(str_starts_with($h, 'HTTP/1.1 200') && str_contains($h, 'roxipam-console-relay') && str_contains($h, 'X-Roxipam-Console-Relay: 1'), 'health: 200 with the banner and header');
$h = $raw("GET /console-relay/proxmox/{$vm} HTTP/1.1\r\nHost: 127.0.0.1:{$appPort}\r\nCookie: {$admin}\r\n\r\n");
$ok(str_starts_with($h, 'HTTP/1.1 400'), 'a plain GET of a console path (no upgrade) is a 400: ' . strtok($h, "\r"));
$h = $raw("GET /console-relay/../api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
$ok(str_starts_with($h, 'HTTP/1.1 404'), 'a path outside /console-relay/proxmox/<id> is a 404: ' . strtok($h, "\r"));
$h = $raw("POST /console-relay/proxmox/{$vm} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n");
$ok(str_starts_with($h, 'HTTP/1.1 404'), 'a POST is a 404');

// ---------------------------------------------------------------------------------------------
$step('Refusals: no session, wrong origin, no execute right, switch off, foreign guest, container, unknown row');
$mint0 = $mints();
[$a0, $c0, $d0] = $auditCount();
$r = $refused($vm, null);
$ok($r['status'] === 401 && $r['close'] === null, "no session: 401 before any upgrade ({$r['status']})");
$r = $refused($vm, 'roxy_ipam_sid=' . str_repeat('a', 26));
$ok($r['status'] === 401, "a made-up session id: 401 ({$r['status']})");
$ok($auditCount()[2] === $d0, 'requests without a session write no audit line');
[$c, $status] = $console($vm, $admin, 0, 'http://evil.example.com');
$ok($c === null && $status === 403, "a foreign Origin with a valid session: 403, no upgrade ({$status})");
[$c, $status] = $console($vm, $admin, 0, null);
$ok($c === null && $status === 403, "no Origin at all: 403 ({$status})");
[$c, $status] = $console($vm, $admin, 0, "https://127.0.0.1:{$appPort}");
$ok($c === null && $status === 403, "the right host over the wrong scheme: 403 ({$status})");
$den = $audit('proxmox.guest.console.denied');
$ok(count($den) === $d0 + 3 && str_contains((string) end($den)['details'], 'wrong origin') && end($den)['username'] === 'con-admin', 'each wrong origin is audited once as denied, with the user: ' . count($den));

$viewer = $login('con-viewer');
$r = $refused($vm, $viewer);
$ok($r['status'] === 101 && ($r['close']['code'] ?? 0) === 4403 && str_contains((string) ($r['close']['reason'] ?? ''), 'cannot open consoles'), 'a viewer (no proxmox execute): closed 4403 with the reason: ' . json_encode($r['close']));
$operatorNoGrant = $login('con-operator');
$q("UPDATE role_permissions SET allowed = 0 WHERE tenant_id = ? AND role = 'operator' AND resource = 'proxmox' AND action = 'execute'", [$tid]);
$r = $refused($vm, $operatorNoGrant);
$ok(($r['close']['code'] ?? 0) === 4403, 'an operator whose execute grant is off: 4403: ' . json_encode($r['close']));
$q("UPDATE role_permissions SET allowed = 1 WHERE tenant_id = ? AND role = 'operator' AND resource = 'proxmox' AND action = 'execute'", [$tid]);
$q('UPDATE virtualizor_servers SET console_enabled = 0 WHERE id = ?', [$sid]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4403 && str_contains((string) ($r['close']['reason'] ?? ''), 'Console access is turned off'), 'the switch off: 4403 with the switch message: ' . json_encode($r['close']));
$q('UPDATE virtualizor_servers SET console_enabled = 1 WHERE id = ?', [$sid]);
$r = $refused($vmB, $admin);
$ok(($r['close']['code'] ?? 0) === 4404 && ($r['close']['reason'] ?? '') === 'Guest not found.', 'tenant B\'s guest row from tenant A: 4404 "Guest not found." (same as a missing row): ' . json_encode($r['close']));
$r = $refused(999999, $admin);
$ok(($r['close']['code'] ?? 0) === 4404, 'a guest row that does not exist: 4404');
$r = $refused($ct, $admin);
$ok(($r['close']['code'] ?? 0) === 4409 && str_contains((string) ($r['close']['reason'] ?? ''), 'Container consoles are not relayed'), 'a container: 4409, not relayed: ' . json_encode($r['close']));
$q('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE id = ?', [$vm2]);
$r = $refused($vm2, $admin);
$ok(($r['close']['code'] ?? 0) === 4409 && str_contains((string) ($r['close']['reason'] ?? ''), 'no longer reported'), 'a removed guest: 4409');
$q('UPDATE virtualizor_vps SET removed_at = NULL WHERE id = ?', [$vm2]);
$ok($mints() === $mint0, 'no refusal minted a ticket (' . ($mints() - $mint0) . ')');
[$a1, $c1, $d1] = $auditCount();
$ok($a1 === $a0 && $c1 === $c0 && $d1 === $d0 + 3 + 7, "every refusal after the session check is one denied line, none open or close ({$d1} denied)");
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The console: the relay authenticates, pixels and keys flow, XVP is dropped, one open and one close');
[$a0, $c0, $d0] = $auditCount();
$mint0 = $mints();
[$c, $status] = $console($vm, $admin);
$ok($c !== null && $status === 101, "upgrade accepted ({$status}): " . substr((string) file_get_contents($relayLog), -1500)) || exit(1);
$name = $c->rfb();
$ok($name === 'stub vm', 'the viewer sees RFB 3.8 with no authentication and the guest\'s ServerInit: ' . var_export($name, true));
$auth = $stubEvents('auth');
$ok(count($auth) === 1 && $auth[0]['ok'] === true, 'the stub saw VNC Authentication with the right one-time password');
$c->send("\x00\x00\x00\x00" . pack('CCCCnnnCCC', 32, 24, 0, 1, 255, 255, 255, 0, 8, 16) . "\0\0\0");
$c->send("\x02\x00" . pack('n', 3) . pack('NNN', 0, 1, 0xFFFFFF21));
$c->send("\x03\x00" . pack('nnnn', 0, 0, 64, 48));
$fb = $c->take(4 + 12 + 64 * 48 * 4, 10);
$ok($fb !== null && substr($fb, 16, 4) === "\xff\x2b\xd6\x00", 'a full update request comes back as 64x48 pixels of the stub\'s colour');
$c->send("\x04\x01\x00\x00" . pack('N', 0x61) . "\x04\x00\x00\x00" . pack('N', 0x61));
$c->send("\xfa\x00\x01\x02");
$c->send("\x05\x00" . pack('nn', 10, 10) . "\x05\x80" . pack('nn', 11, 11) . "\x00");
$c->send("\x06\x00\x00\x00" . pack('N', 5) . 'hello');
$c->send("\x03\x01" . pack('nnnn', 0, 0, 64, 48));
$c->pump(1.5);
$msgs = $stubEvents('msg');
$types = array_column($msgs, 'type');
$ok(in_array(4, $types, true) && count(array_filter($msgs, static fn ($m) => $m['type'] === 4 && $m['keysym'] === 0x61)) === 2, 'the key "a" reached the guest (down and up)');
$ok(!in_array(250, $types, true) && !array_filter($msgs, static fn ($m) => !empty($m['unknown'])), 'the XVP power message (250) never reached the guest: ' . json_encode(array_values(array_unique($types))));
$ok(in_array(5, $types, true) && in_array(6, $types, true) && $c->closed === null, 'pointer (plain and extended buttons) and clipboard text pass, the session stays open');
$lastMint = array_values(array_filter($stubEvents('mint'), static fn ($e) => $e['ok']));
$ok($mints() === $mint0 + 1 && (end($lastMint)['form'] ?? '') === 'websocket=1' && (end($lastMint)['call'] ?? '') === 'qemu/vncproxy', 'one ticket was minted for the connection, by vncproxy with websocket=1 and nothing else');
$open = $audit('proxmox.guest.console.open');
$ok(count($open) === $a0 + 1 && end($open)['target'] === 'guest:100' && end($open)['username'] === 'con-admin' && str_contains((string) end($open)['details'], '"via":"relay"'), 'one open line: user, guest, server, via relay');
$c->close();
usleep(800000);
$close = $audit('proxmox.guest.console.close');
$det = json_decode((string) (end($close)['details'] ?? '{}'), true) ?: [];
$ok(count($close) === $c0 + 1 && ($det['reason'] ?? '') === 'closed by the viewer' && isset($det['seconds'], $det['bytes_to_guest'], $det['bytes_to_browser']), 'one close line with why, how long and how much: ' . json_encode($det));
$ok($auditCount()[2] === $d0, 'and no denied line');

// ---------------------------------------------------------------------------------------------
$step('A fresh ticket per connection; the stub refuses a reused ticket');
$mint0 = $mints();
for ($i = 0; $i < 2; $i++) {
    [$c] = $console($vm, $admin);
    $ok($c !== null && $c->rfb() === 'stub vm', "connection {$i} opens");
    $c?->close();
}
$tickets = array_column(array_slice(array_filter($stubEvents('mint'), static fn ($e) => $e['ok']), -2), 'ticket');
$ok($mints() === $mint0 + 2 && count(array_unique($tickets)) === 2, 'two connections, two distinct tickets');
$reuse = static function (string $ticket, bool $withToken) use ($stubPort): string {
    $s = stream_socket_client("tls://127.0.0.1:{$stubPort}", $e, $es, 5, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]));
    $st = json_decode((string) file_get_contents($GLOBALS['stubState']), true)['tickets'][$ticket] ?? ['port' => 5900];
    fwrite($s, 'GET /api2/json/nodes/pve1/qemu/100/vncwebsocket?' . http_build_query(['port' => $st['port'], 'vncticket' => $ticket]) . " HTTP/1.1\r\nHost: x\r\n"
        . ($withToken ? 'Authorization: PVEAPIToken=' . TOKEN_ID . '=' . SECRET . "\r\n" : '') . "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " . WebSocket::newKey() . "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
    $line = (string) fgets($s);
    fclose($s);
    return trim($line);
};
$GLOBALS['stubState'] = $stubState;
$ok(str_starts_with($reuse($tickets[0], true), 'HTTP/1.1 401'), 'replaying a used ticket with the token: 401 at the stub (a ticket is good once)');
$ok(str_starts_with($reuse($tickets[1], false), 'HTTP/1.1 401'), 'a ticket without the token: 401 No ticket (as on the live box)');
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Hostile viewer: an oversized frame, an unknown RFB message, a text frame, an unmasked frame');
$hostile = static function (callable $act) use ($console, $vm, $admin): ?array {
    [$c] = $console($vm, $admin);
    if ($c === null || $c->rfb() !== 'stub vm') {
        return ['code' => -1, 'reason' => 'did not open'];
    }
    $act($c);
    $c->pump(5);
    @fclose($c->s);
    return $c->closed;
};
$r = $hostile(static fn (WsClient $c) => $c->send(str_repeat("\x03", 1048577)));
$ok(($r['code'] ?? 0) === 1009, 'a 1 MiB + 1 frame: closed 1009: ' . json_encode($r));
$r = $hostile(static fn (WsClient $c) => $c->send("\x4d\x00\x00\x00"));
$ok(($r['code'] ?? 0) === 1008, 'an unknown RFB message (77): closed 1008: ' . json_encode($r));
$r = $hostile(static fn (WsClient $c) => $c->send("\x06\x00\x00\x00" . pack('N', 300000)));
$ok(($r['code'] ?? 0) === 1008, 'clipboard text announced at 300 KB: closed 1008: ' . json_encode($r));
$r = $hostile(static fn (WsClient $c) => $c->send('{"cmd":"stop"}', WebSocket::OP_TEXT));
$ok(($r['code'] ?? 0) === 1003, 'a text frame: closed 1003: ' . json_encode($r));
$r = $hostile(static fn (WsClient $c) => $c->send("\x04\x01\x00\x00\x00\x00\x00\x61", WebSocket::OP_BINARY, false));
$ok(($r['code'] ?? 0) === 1002, 'an unmasked frame: closed 1002: ' . json_encode($r));
$ok(!in_array(77, array_column($stubEvents('msg'), 'type'), true), 'none of it reached the guest');
$closes = array_slice($audit('proxmox.guest.console.close'), -5);
$ok(count(array_filter($closes, static fn ($r) => str_contains((string) $r['details'], 'frame too large'))) === 1, 'the oversized frame is the close reason in the audit log');
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Hostile Proxmox: a 401 echoing the credentials, a frame carrying them, the secret split over frames or cut short, a 64 MiB frame, a refused password');
$fault(['ws_echo' => true]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'HTTP 401') && !str_contains((string) $r['close']['reason'], SECRET) && !str_contains((string) $r['close']['reason'], 'PVEVNC'),
    'an upgrade answered 401 with the token and ticket echoed: 4502, the reason carries neither: ' . json_encode($r['close']));
$fault(['frame_echo' => true]);
[$c] = $console($vm, $admin);
$name = $c?->rfb();
$c?->pump(3);
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && !str_contains($c->all, SECRET) && !str_contains($c->all, 'PVEVNC'), 'a frame from Proxmox carrying the token and ticket: the session ends (1011), the viewer never gets them: ' . json_encode($c?->closed));
$fault(['split_echo' => true]);
[$c] = $console($vm, $admin);
$c?->rfb();
$c?->pump(3);
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && !str_contains($c->all, substr(SECRET, 0, 4)),
    'the token secret split over two frames: the session ends (1011) and not even its first four characters reach the viewer: ' . json_encode($c?->closed));
$fault(['partial_echo' => true]);
[$c] = $console($vm, $admin);
$c?->rfb();
$t0 = microtime(true);
$c?->pump(5);
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && !str_contains($c->all, substr(SECRET, 0, 4)) && microtime(true) - $t0 < 4.5,
    'the start of the token secret with nothing after it: held back, then the session ends (1011) instead of passing it on: ' . json_encode($c?->closed));
$fault(['huge_frame' => true]);
[$c] = $console($vm, $admin);
$c?->rfb();
$c?->pump(3);
$ok(($c->closed['code'] ?? 0) === 1011, 'a 64 MiB frame from Proxmox: refused, closed 1011: ' . json_encode($c?->closed));
$fault(['rfb_refuse' => true]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'refused the console password'), 'Proxmox refusing the VNC password: 4502: ' . json_encode($r['close']));
$fault([]);
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Re-checks: sign-out, the switch turned off and the execute grant revoked each end an open console');
$reopen = static function (string $cookie) use ($console, $vm): ?WsClient {
    [$c] = $console($vm, $cookie);
    return $c !== null && $c->rfb() === 'stub vm' ? $c : null;
};
$s2 = $login('con-admin2');
$c = $reopen($s2);
$ok($c !== null, 'a second admin opens a console') || exit(1);
$r = $http('POST', '/api/auth/logout', [], $s2);
$c->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'session ended'), "signing out ({$r['status']}) closes the open console within a re-check: " . json_encode($c->closed));
usleep(300000);
$last = $audit('proxmox.guest.console.close');
$ok(str_contains((string) end($last)['details'], 'session ended') && end($last)['username'] === 'con-admin2', 'the close line names the user and why');
$c = $reopen($admin);
$q('UPDATE virtualizor_servers SET console_enabled = 0 WHERE id = ?', [$sid]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'Console access is turned off'), 'turning the console switch off ends the open console: ' . json_encode($c?->closed));
$q('UPDATE virtualizor_servers SET console_enabled = 1 WHERE id = ?', [$sid]);
$operator = $login('con-operator');
$c = $reopen($operator);
$ok($c !== null, 'an operator with a proxmox execute grant opens a console');
$q("UPDATE role_permissions SET allowed = 0 WHERE tenant_id = ? AND role = 'operator' AND resource = 'proxmox' AND action = 'execute'", [$tid]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'cannot open consoles'), 'revoking the grant ends it: ' . json_encode($c?->closed));
$q("UPDATE role_permissions SET allowed = 1 WHERE tenant_id = ? AND role = 'operator' AND resource = 'proxmox' AND action = 'execute'", [$tid]);
$c = $reopen($admin);
$q('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE id = ?', [$vm]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401, 'the guest vanishing from Proxmox ends it');
$q('UPDATE virtualizor_vps SET removed_at = NULL WHERE id = ?', [$vm]);
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The rate limit: the button and the relay share the user\'s action budget');
$s3 = $login('con-admin3');
$limited = null;
for ($i = 1; $i <= 22; $i++) {
    $r = $http('POST', "/api/proxmox/guests/{$vm}/console", [], $s3);
    if ($r['status'] === 429) {
        $limited = $i;
        break;
    }
}
$r = $refused($vm, $s3);
$ok(($r['close']['code'] ?? 0) === 4429 && str_contains((string) $r['close']['reason'], 'Too many'), 'once limited, the relay refuses with 4429: ' . json_encode($r['close']));
$ok($limited === 21, "the button counts against the user's action budget (the 21st click in a minute is refused: {$limited})");
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The Console button and the console page');
$r = $http('POST', "/api/proxmox/guests/{$vm}/console", [], $admin);
$ok($r['status'] === 200 && ($r['json']['console'] ?? false) === true && ($r['json']['relay'] ?? false) === true && ($r['json']['url'] ?? '') === "/console/proxmox/{$vm}",
    'relay up, a VM: the button opens the panel\'s console page: ' . $r['body']);
$r = $http('POST', "/api/proxmox/guests/{$ct}/console", [], $admin);
$ok(($r['json']['console'] ?? true) === false && str_contains((string) ($r['json']['url'] ?? ''), '#v1:0:=lxc%2F200') && str_contains((string) ($r['json']['reason'] ?? ''), 'container consoles are not relayed'),
    'a container: the guest\'s page in Proxmox, with why: ' . $r['body']);
$page = $http('GET', "/console/proxmox/{$vm}", null, $admin, []);
$csp = implode("\n", array_filter($page['headers'], static fn ($h) => stripos($h, 'Content-Security-Policy:') === 0));
$ok($page['status'] === 200 && str_contains($page['body'], 'data-ws="/console-relay/proxmox/' . $vm . '"') && str_contains($page['body'], '/assets/console.js')
    && str_contains($page['body'], 'web-&lt;b&gt;1&lt;/b&gt;') && !str_contains($page['body'], '<b>1</b>'), 'the console page: the relay path, the module, the guest name escaped');
$ok(str_contains($csp, "script-src 'self'") && str_contains($csp, "connect-src 'self' wss://127.0.0.1:{$appPort} ws://127.0.0.1:{$appPort}") && str_contains($csp, "frame-ancestors 'none'") && !str_contains($page['body'], 'https://cdn'),
    'its CSP allows scripts and websockets from this origin only, and nothing loads from a CDN: ' . $csp);
foreach (['core/rfb.js', 'core/websock.js', 'vendor/pako/lib/zlib/inflate.js', 'LICENSE.txt'] as $f) {
    $a = $http('GET', "/assets/vendor/novnc/{$f}", null, null, []);
    $ok($a['status'] === 200 && strlen($a['body']) > 100, "the vendored noVNC is served from the panel: {$f}");
}
$r = $http('GET', "/console/proxmox/{$vm}", null, null, []);
$ok($r['status'] === 302 && in_array('Location: /login', $r['headers'], true), "signed out: the page sends you to sign in ({$r['status']})");
$r = $http('GET', "/console/proxmox/{$vmB}", null, $admin, []);
$ok($r['status'] === 200 && str_contains($r['body'], 'data-error="Guest not found."') && str_contains($r['body'], 'data-ws=""') && !str_contains($r['body'], 'b-guest'), 'tenant B\'s guest: a page that says not found and leaks nothing');
$r = $http('GET', "/console/proxmox/{$vm}", null, $viewer, []);
$ok($r['status'] === 200 && str_contains($r['body'], 'cannot open consoles') && str_contains($r['body'], 'data-ws=""'), 'a viewer: the page says why, no websocket path');
$r = $http('GET', '/console-relay/ping', null, $admin, []);
$ok($r['status'] === 503 && !array_filter($r['headers'], static fn ($h) => stripos($h, 'X-Roxipam-Console-Relay') === 0) && str_contains((string) ($r['json']['error'] ?? ''), 'no location for /console-relay/'),
    'with no nginx route, /console-relay/ reaches PHP: a plain 503 without the relay header, never a 500');
$r = $http('GET', "/console-relay/proxmox/{$vm}", null, $admin, ['Upgrade: websocket', 'Connection: Upgrade']);
$ok($r['status'] === 503, 'the websocket path itself too');

proc_terminate($procs[$relayProc]);
for ($i = 0; $i < 50 && $up($relayPort); $i++) {
    usleep(100_000);
}
$r = $http('POST', "/api/proxmox/guests/{$vm}/console", [], $admin);
$ok($r['status'] === 200 && ($r['json']['console'] ?? true) === false && str_contains((string) ($r['json']['url'] ?? ''), '#v1:0:=qemu%2F100') && str_contains((string) ($r['json']['reason'] ?? ''), 'relay is not running')
    && str_contains((string) ($r['json']['message'] ?? ''), 'console relay or a Proxmox login'), 'relay stopped: the button falls back to the guest\'s page with the one-line why: ' . $r['body']);
$start($relayCmd, $relayLog);
$relayProc = array_key_last($procs);
for ($i = 0; $i < 50 && !$up($relayPort); $i++) {
    usleep(100_000);
}

// ---------------------------------------------------------------------------------------------
$nginx = trim((string) shell_exec('command -v nginx 2>/dev/null'));
if ($nginx === '') {
    $step('nginx: SKIPPED (no nginx binary); the location block was not exercised');
} else {
    $step('Through nginx with deploy/nginx-console-relay.conf');
    $ngPort = $freePort();
    @mkdir("{$tmp}/ng");
    $block = str_replace('127.0.0.1:8095', "127.0.0.1:{$relayPort}", (string) file_get_contents($root . '/deploy/nginx-console-relay.conf'));
    file_put_contents("{$tmp}/ng/nginx.conf", "pid {$tmp}/ng/nginx.pid;\nerror_log {$tmp}/ng/error.log;\nevents {}\nhttp {\n access_log {$tmp}/ng/access.log;\n"
        . " client_body_temp_path {$tmp}/ng; proxy_temp_path {$tmp}/ng; fastcgi_temp_path {$tmp}/ng; uwsgi_temp_path {$tmp}/ng; scgi_temp_path {$tmp}/ng;\n"
        . " server {\n  listen 127.0.0.1:{$ngPort};\n  location / { proxy_pass http://127.0.0.1:{$appPort}; proxy_set_header Host \$http_host; }\n{$block}\n }\n}\n");
    exec(escapeshellarg($nginx) . ' -t -e ' . escapeshellarg("{$tmp}/ng/error.log") . ' -p ' . escapeshellarg("{$tmp}/ng") . ' -c ' . escapeshellarg("{$tmp}/ng/nginx.conf") . ' 2>&1', $o, $rc);
    $ok($rc === 0, 'nginx -t accepts the shipped location block: ' . implode(' ', $o));
    exec(escapeshellarg($nginx) . ' -e ' . escapeshellarg("{$tmp}/ng/error.log") . ' -p ' . escapeshellarg("{$tmp}/ng") . ' -c ' . escapeshellarg("{$tmp}/ng/nginx.conf") . ' 2>&1', $o, $rc);
    for ($i = 0; $i < 50 && !$up($ngPort); $i++) {
        usleep(100_000);
    }
    $nginxPid = (int) @file_get_contents("{$tmp}/ng/nginx.pid") ?: null;
    $pingCtx = stream_context_create(['http' => ['ignore_errors' => true, 'timeout' => 5]]);
    @file_get_contents("http://127.0.0.1:{$ngPort}/console-relay/ping", false, $pingCtx);
    $ok(in_array('X-Roxipam-Console-Relay: 1', $http_response_header ?? [], true), 'through nginx, /console-relay/ping reaches the relay (the page\'s route probe)');
    $wsOpenNg = static function (string $cookie) use ($ngPort): ?WsClient {
        $s = @stream_socket_client("tcp://127.0.0.1:{$ngPort}", $e, $es, 5);
        $host = "127.0.0.1:{$ngPort}";
        fwrite($s, "GET /console-relay/proxmox/" . $GLOBALS['vmRow'] . " HTTP/1.1\r\nHost: {$host}\r\nOrigin: http://{$host}\r\nCookie: {$cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            . 'Sec-WebSocket-Key: ' . WebSocket::newKey() . "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
        $head = WebSocket::readHead($s, 16384, 10);
        return $head !== null && str_starts_with($head[0], 'HTTP/1.1 101') ? new WsClient($s, $head[1]) : null;
    };
    $GLOBALS['vmRow'] = $vm;
    $c = $wsOpenNg($admin);
    $ok($c !== null && $c->rfb() === 'stub vm', 'a console through nginx opens (Host, Origin and scheme as nginx passes them)');
    $c?->close();
    if ($renderOut !== null) {
        file_put_contents($renderOut, json_encode(['base' => "http://127.0.0.1:{$ngPort}", 'appBase' => $base, 'cookie' => $admin, 'guest' => $vm, 'stubLog' => $stubLog, 'done' => "{$tmp}/render.done"]));
        $step('Render check: waiting for Chromium (tests/console-render-check.mjs)');
        for ($i = 0; $i < 1200 && !is_file("{$tmp}/render.done"); $i++) {
            usleep(100_000);
        }
        $ok(is_file("{$tmp}/render.done"), 'the render check finished');
    }
}

// ---------------------------------------------------------------------------------------------
$step('No token secret, ticket or VNC password anywhere it could leak');
$minted = array_filter($stubEvents('mint'), static fn ($e) => $e['ok']);
$tickets = array_column($minted, 'ticket');
$state = json_decode((string) file_get_contents($stubState), true);
$passwords = array_column($state['tickets'] ?? [], 'password');
$needles = array_merge([SECRET], $tickets, $passwords);
$ok(count($tickets) > 5 && count($passwords) === count($tickets), count($tickets) . ' tickets were minted during the run');
$where = ["{$tmp}/app.log" => 'app log', $relayLog => 'relay log'];
foreach (glob($root . '/storage/logs/*') ?: [] as $f) {
    $where[$f] = basename($f);
}
if (is_file("{$tmp}/ng/access.log")) {
    $where["{$tmp}/ng/access.log"] = 'nginx access log';
    $where["{$tmp}/ng/error.log"] = 'nginx error log';
}
$leaks = [];
foreach ($where as $f => $label) {
    $text = (string) @file_get_contents($f);
    foreach ($needles as $n) {
        if ($n !== '' && str_contains($text, $n)) {
            $leaks[] = $label;
            break;
        }
    }
}
$auditText = implode("\n", $q('SELECT CONCAT(target, details) FROM audit_log')->fetchAll(PDO::FETCH_COLUMN));
foreach ($needles as $n) {
    if (str_contains($auditText, $n) || str_contains($auditText, 'PVEVNC')) {
        $leaks[] = 'audit_log';
        break;
    }
}
$ok($leaks === [], 'none in the app log, the relay log, storage/logs, nginx\'s logs or the audit log: ' . json_encode(array_values(array_unique($leaks))));
$ok(!str_contains($page['body'], SECRET) && !str_contains($page['body'], TOKEN_ID) && !str_contains($page['body'], 'PVEVNC'), 'nor in the console page (not even the token ID)');

$step('Unit: the RFB filter, VNC authentication and the client allowlist');
$f = new RfbFilter();
[$out, $why] = $f->feed("\x04\x01\x00\x00\x00\x00\x00\x61\xfa\x00\x01\x02\x05\x00\x00\x01\x00\x01");
$ok($why === null && $out === "\x04\x01\x00\x00\x00\x00\x00\x61\x05\x00\x00\x01\x00\x01" && $f->dropped === 1, 'a key and a pointer pass, an XVP message between them is dropped');
[$out, $why] = (new RfbFilter())->feed("\xff\x01\x00\x00");
$ok($why !== null && $out === '', 'a QEMU audio message ends the session');
[$out, $why] = (new RfbFilter())->feed("\x04\x01\x00");
$ok($why === null && $out === '', 'half a message waits for the rest');
$ok(bin2hex(VncAuth::response('pveVNC12xx', hex2bin('000102030405060708090a0b0c0d0e0f'))) === '9fcbf7fcba3af628ea0275dd8bef0743'
    && bin2hex(VncAuth::encryptBlock(hex2bin('133457799BBCDFF1'), hex2bin('0123456789abcdef'))) === '85e813540f0ab405', 'DES and the VNC response match OpenSSL\'s reference values');
$C = App\Proxmox\Client::class;
$ok($C::allowedCall('POST', '/nodes/pve1/qemu/100/vncproxy', ['websocket' => 1]) && !$C::allowedCall('POST', '/nodes/pve1/lxc/100/termproxy', ['websocket' => 1])
    && !$C::allowedCall('POST', '/nodes/pve1/qemu/100/vncproxy', ['websocket' => 1, 'generate-password' => 1]) && !$C::allowedCall('POST', '/nodes/pve1/qemu/100/status/stop', ['websocket' => 1])
    && !$C::allowedCall('POST', '/nodes/pve1/qemu/100/vncproxy', ['websocket' => 0]) && !$C::allowedCall('DELETE', '/nodes/pve1/qemu/100', []),
    'the allowlist takes websocket=1 on a VM\'s vncproxy and nowhere else, and still refuses every destructive call');

$guardNew = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($guardNew, 'TenantScopeError'), 'the tenant guard logged no TenantScopeError');
$appErr = (string) @file_get_contents("{$tmp}/app.log");
$ok(!preg_match('/PHP (Fatal|Warning)|Uncaught/', $appErr) && !preg_match('/\] error:|Uncaught|Fatal|Warning/', (string) file_get_contents($relayLog)), 'no PHP warning or error in the app or the relay: ' . substr((string) file_get_contents($relayLog), 0, 400));

echo "\n" . ($failures ? count($failures) . " of {$checks} checks failed." : "{$checks} checks, 0 failed.") . "\n";
exit($failures ? 1 : 0);
