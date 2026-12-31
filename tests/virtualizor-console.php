<?php

declare(strict_types=1);

/*
 * The Virtualizor console through the relay, end to end: the real app (php -S, tenant guard
 * enforcing), the real relay daemon (bin/console-relay.php), the fake Virtualizor Admin API
 * (tests/stubs/virtualizor-api.php on 127.0.0.1:4085 over TLS: act=vnc, and its noVNC websocket
 * proxy bridging to the VNC port) and a stub VNC server (tests/stubs/vnc-server.php: RFB 3.8 with
 * VNC Authentication), on a fresh database. Optionally through nginx with
 * deploy/nginx-console-relay.conf when an nginx binary exists.
 *
 *   refusals: no session (401), a wrong Origin (403), no virtualizor execute right, the switch
 *   off, another tenant's VPS row (same vpsid), a container, a removed VPS, an unknown row; each
 *   audited once as denied (except no session) and none asks Virtualizor for VNC details;
 *   the console over Virtualizor's noVNC websocket: VNC auth done by the relay, ServerInit and
 *   pixels reach the viewer, a key reaches the guest, XVP does not, one open and one close;
 *   fresh VNC details per connection: a rotated (earlier) password no longer opens the guest;
 *   the direct VNC port when the noVNC websocket is off, and never a port on another host;
 *   hostile viewers; a hostile Virtualizor (an API error echoing the credentials, a 401 echoing
 *   the VNC password, a bad websocket handshake, a 64 MiB frame, a frame carrying the API key,
 *   pass and VNC password, the pass split over writes or cut short, a refused password, VNC
 *   details pointing at a metadata address or a non-VNC port);
 *   act=vnc answer shapes: Access Denied names the Launch VNC permission and quotes the scrubbed
 *   server message in the console close reason and the audit .denied line, an empty info block
 *   keeps the "is VNC enabled" wording, a normal answer carries host/port/password, a refusal on
 *   the fallback path names Launch VNC, and a 403 from noVNC falls back to the VNC port;
 *   re-checks: sign-out, the switch off, the grant revoked, the VPS removed end an open console;
 *   the rate limit shared with the button; the Console button and the console page;
 *   no API key, pass or VNC password in any answer, log, audit row or rendered page.
 *
 *   scripts/check-virtualizor-console.sh   (throwaway MariaDB in Docker, MARIADB_IMAGE; needs
 *                                           127.0.0.1:4085 free for the Virtualizor stub)
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';
require __DIR__ . '/lib/ws-client.php';

use App\Console\WebSocket;
use App\Support\TenantGuard;
use App\Support\Uuid;

const PASSWORD = 'vz-console-pass-1';
const API_KEY = 'VZKEYaaaaaaaaaaaaaaaaaaaaaaaaaa1';
const API_PASS = 'VZPASSbbbbbbbbbbbbbbbbbbbbbbbbb2';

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
if (($probe = @stream_socket_server('tcp://127.0.0.1:4085')) === false) {
    fwrite(STDERR, "127.0.0.1:4085 is taken: the Virtualizor stub needs it (another check running?).\n");
    exit(1);
}
fclose($probe);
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
$vncPort = $freePort();
$relayPort = $freePort();
$appEnv = [
    'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)),
    'HYPERVISOR_ALLOW_LOOPBACK' => 'true', 'CONSOLE_RELAY_LISTEN' => "127.0.0.1:{$relayPort}", 'CONSOLE_RELAY_RECHECK' => '1', 'CONSOLE_RELAY_MAX_FRAME' => '1048576',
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
$tmp = sys_get_temp_dir() . '/roxipam-vzconsole-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, admin, operators and a viewer; a Virtualizor server with VPS; tenant B with the same VPS id');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php vz-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$hash = password_hash(PASSWORD, PASSWORD_DEFAULT);
foreach (['vz-admin2' => 'admin', 'vz-admin3' => 'admin', 'vz-operator' => 'operator', 'vz-viewer' => 'viewer'] as $u => $role) {
    $q('INSERT INTO users (uuid, tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?, ?)', [Uuid::v4(), $tid, $u, $hash, $role]);
}
$q("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (?, 'operator', 'virtualizor', 'read', 1), (?, 'operator', 'virtualizor', 'execute', 1)", [$tid, $tid]);
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
[$code, $out] = $sh('-r ' . escapeshellarg('require "bootstrap.php"; App\Support\Tenant::set(' . $tid . '); echo App\Virtualizor\Servers::create("vz-stub", "127.0.0.1", "' . API_KEY . '", "' . API_PASS . '", null);'));
$sid = (int) trim($out);
$ok($code === 0 && $sid > 0, "server created ({$out})") || exit(1);
$q('UPDATE virtualizor_servers SET console_enabled = 1, power_enabled = 1 WHERE id = ?', [$sid]);
$vps = static function (string $vpsid, string $virt, string $name, ?int $server = null, ?int $tenant = null) use ($q, $pdo, $sid, $tid): int {
    $q("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, hostname, virt, state, first_seen_at, last_synced_at) VALUES (?, ?, ?, ?, 'vps.example.com', ?, 'running', UTC_TIMESTAMP(), UTC_TIMESTAMP())",
        [$tenant ?? $tid, $server ?? $sid, $vpsid, $name, $virt]);
    return (int) $pdo->lastInsertId();
};
$vm = $vps('101', 'kvm', 'web-<b>1</b>');
$ct = $vps('201', 'openvz', 'ct-1');
$vzk = $vps('301', 'vzk', 'vzk-1');
$q("INSERT INTO tenants (uuid, slug, name, status) VALUES (?, 'tenant-b', 'Tenant B', 'active')", [Uuid::v4()]);
$tidB = (int) $pdo->lastInsertId();
$q("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, console_enabled) VALUES (?, 'ui', 'virtualizor', 'vz-b', '127.0.0.1', 1)", [$tidB]);
$sidB = (int) $pdo->lastInsertId();
[$code, $out] = $sh('-r ' . escapeshellarg('require "bootstrap.php"; App\Support\Tenant::set(' . $tidB . '); App\Support\Database::run("UPDATE virtualizor_servers SET credentials = ? WHERE id = ? AND tenant_id = @tenant", [App\Virtualizor\Servers::seal(' . $sidB . ', "127.0.0.1", "' . API_KEY . '", "' . API_PASS . '"), ' . $sidB . ']);'));
$vmB = $vps('101', 'kvm', 'b-vps', $sidB, $tidB);

// ---------------------------------------------------------------------------------------------
$step('Start the fake Virtualizor (API + noVNC proxy), the stub VNC server, the relay and the app');
$cfgFile = "{$tmp}/virtualizor.json";
$baseCfg = [
    API_KEY => [['vpsid' => 101, 'hostname' => 'vps.example.com', 'ips' => ['192.0.2.10']], ['vpsid' => 201, 'hostname' => 'ct.example.com', 'ips' => ['192.0.2.11'], 'virt' => 'openvz']],
    '_vnc' => ['101' => ['host' => '127.0.0.1', 'port' => $vncPort, 'password' => 'first-pw']],
    '_vnc_rotate' => true,
    '_vnc_creds' => ['key' => API_KEY, 'pass' => API_PASS],
];
$setCfg = static function (array $more) use ($cfgFile, $baseCfg): void {
    $cur = json_decode((string) @file_get_contents($cfgFile), true) ?: [];
    $cfg = $baseCfg;
    $cfg['_vnc'] = $cur['_vnc'] ?? $baseCfg['_vnc'];
    $cfg['_vnc_issued'] = $cur['_vnc_issued'] ?? [];
    foreach ($more as $k => $v) {
        $cfg[$k] = $v;
    }
    file_put_contents($cfgFile, json_encode($cfg, JSON_UNESCAPED_SLASHES), LOCK_EX);
};
$setCfg([]);
$apiLog = "{$tmp}/api.log";
$vncLog = "{$tmp}/vnc.log";
touch($apiLog);
touch($vncLog);
$relayLog = "{$tmp}/relay.log";
$procs = [];
$start = static function (string $cmd, string $log) use ($root, &$procs): void {
    $procs[] = proc_open('exec ' . $cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $pipes, $root);
};
$start('env STUB_VPS_FILE=' . escapeshellarg($cfgFile) . ' STUB_LOG=' . escapeshellarg($apiLog) . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls', "{$tmp}/api.out");
$start(escapeshellarg(PHP_BINARY) . " tests/stubs/vnc-server.php --listen=127.0.0.1:{$vncPort} --config=" . escapeshellarg($cfgFile) . ' --vpsid=101 --log=' . escapeshellarg($vncLog), "{$tmp}/vnc.out");
$relayCmd = 'env ' . $envPrefix(['DB_HOST' => env('DB_HOST'), 'DB_PORT' => env('DB_PORT'), 'DB_DATABASE' => $dbName, 'DB_USERNAME' => env('DB_USERNAME'), 'DB_PASSWORD' => env('DB_PASSWORD')])
    . escapeshellarg(PHP_BINARY) . ' bin/console-relay.php';
$start($relayCmd, $relayLog);
$relayProc = array_key_last($procs);
$base = "http://127.0.0.1:{$appPort}";
$start('env ' . $envPrefix(['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base]) . escapeshellarg(PHP_BINARY) . " -S 127.0.0.1:{$appPort} -t public public/index.php", "{$tmp}/app.log");
$nginxPid = null;
register_shutdown_function(static function () use (&$procs, $tmp, &$nginxPid): void {
    if (getenv('VZ_KEEP_LOGS')) {
        foreach (glob("{$tmp}/*.log") ?: [] as $f) {
            @copy($f, getenv('VZ_KEEP_LOGS') . '/' . basename($f));
        }
    }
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
for ($i = 0; $i < 100 && !($up($appPort) && $up(4085) && $up($vncPort) && $up($relayPort)); $i++) {
    usleep(100_000);
}
$ok($up($appPort) && $up(4085) && $up($vncPort) && $up($relayPort), 'the app, both stubs and the relay listen: ' . substr((string) @file_get_contents($relayLog) . (string) @file_get_contents("{$tmp}/api.out"), 0, 600)) || exit(1);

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
$admin = $login('vz-admin');
$ok($admin !== null, 'admin logs in') || exit(1);
$vncEvents = static fn (string $event = '') => array_values(array_filter(array_map(static fn ($l) => json_decode($l, true), file($vncLog, FILE_IGNORE_NEW_LINES) ?: []), static fn ($e) => is_array($e) && ($event === '' || $e['event'] === $event)));
$apiLines = static fn (string $prefix) => array_values(array_filter(file($apiLog, FILE_IGNORE_NEW_LINES) ?: [], static fn ($l) => str_starts_with($l, $prefix)));
$vncCalls = static fn () => count($apiLines('vnc '));
$audit = static fn (string $action) => $q('SELECT * FROM audit_log WHERE action = ? ORDER BY id', [$action])->fetchAll();
$auditCount = static fn () => [count($audit('virtualizor.vps.console.open')), count($audit('virtualizor.vps.console.close')), count($audit('virtualizor.vps.console.denied'))];
$resetLimits = static fn () => $q('DELETE FROM auth_throttle');
$lastDetail = static fn (string $action) => json_decode((string) (($r = $audit($action)) ? end($r)['details'] : '{}'), true) ?: [];

$wsOpen = static function (int $port, string $path, ?string $cookie, ?string $origin = 'default') use ($appPort): array {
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
    fwrite($s, implode("\r\n", $headers) . "\r\n\r\n");
    $head = WebSocket::readHead($s, 16384, 30);
    if ($head === null) {
        return [null, 0, '', ''];
    }
    $status = preg_match('#^HTTP/1\.1 (\d{3})#', $head[0], $m) ? (int) $m[1] : 0;
    return [$status === 101 ? $s : null, $status, $head[0], $head[1]];
};
$console = static function (int $row, ?string $cookie, ?string $origin = 'default') use ($wsOpen, $relayPort): array {
    [$s, $status, $head, $rest] = $wsOpen($relayPort, '/console-relay/virtualizor/' . $row, $cookie, $origin);
    return [$s === null ? null : new WsClient($s, $rest), $status, $head];
};
$refused = static function (int $row, ?string $cookie) use ($console): array {
    [$c, $status, $head] = $console($row, $cookie);
    if ($c === null) {
        return ['status' => $status, 'head' => $head, 'close' => null, 'all' => ''];
    }
    $c->pump(30);
    @fclose($c->s);
    return ['status' => $status, 'head' => $head, 'close' => $c->closed, 'all' => $c->all];
};
$open = static function (string $cookie) use ($console, $vm): ?WsClient {
    [$c] = $console($vm, $cookie);
    return $c !== null && $c->rfb() === 'stub vps' ? $c : null;
};
$issued = static fn () => (json_decode((string) file_get_contents($cfgFile), true) ?: [])['_vnc_issued'] ?? [];
$currentPw = static fn () => (json_decode((string) file_get_contents($cfgFile), true) ?: [])['_vnc']['101']['password'] ?? '';

// ---------------------------------------------------------------------------------------------
$step('The relay takes /console-relay/virtualizor/<id> and nothing else under it');
$raw = static function (string $request) use ($relayPort): string {
    $s = stream_socket_client("tcp://127.0.0.1:{$relayPort}", $e, $es, 5);
    fwrite($s, $request);
    stream_set_timeout($s, 5);
    $out = stream_get_contents($s);
    fclose($s);
    return (string) $out;
};
$ok(str_starts_with($raw("GET /console-relay/virtualizor/{$vm} HTTP/1.1\r\nHost: 127.0.0.1:{$appPort}\r\nCookie: {$admin}\r\n\r\n"), 'HTTP/1.1 400'), 'a plain GET (no upgrade) is a 400');
$ok(str_starts_with($raw("GET /console-relay/virtualizor/0 HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), 'HTTP/1.1 404'), 'row id 0 is a 404');
$ok(str_starts_with($raw("GET /console-relay/virtualizor/{$vm}/x HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), 'HTTP/1.1 404'), 'a longer path is a 404');
$ok(str_starts_with($raw("POST /console-relay/virtualizor/{$vm} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"), 'HTTP/1.1 404'), 'a POST is a 404');

// ---------------------------------------------------------------------------------------------
$step('Refusals: no session, wrong origin, no execute right, switch off, another tenant\'s VPS, container, removed, unknown row');
$calls0 = $vncCalls();
[$a0, $c0, $d0] = $auditCount();
$r = $refused($vm, null);
$ok($r['status'] === 401 && $r['close'] === null, "no session: 401 before any upgrade ({$r['status']})");
$ok($auditCount()[2] === $d0, 'no session writes no audit line');
[$c, $status] = $console($vm, $admin, 'http://evil.example.com');
$ok($c === null && $status === 403, "a foreign Origin: 403 ({$status})");
$viewer = $login('vz-viewer');
$r = $refused($vm, $viewer);
$ok(($r['close']['code'] ?? 0) === 4403 && str_contains((string) ($r['close']['reason'] ?? ''), 'cannot open consoles'), 'a viewer (no virtualizor execute): 4403: ' . json_encode($r['close']));
$operatorNoGrant = $login('vz-operator');
$q("UPDATE role_permissions SET allowed = 0 WHERE tenant_id = ? AND role = 'operator' AND resource = 'virtualizor' AND action = 'execute'", [$tid]);
$r = $refused($vm, $operatorNoGrant);
$ok(($r['close']['code'] ?? 0) === 4403, 'an operator whose virtualizor execute grant is off: 4403: ' . json_encode($r['close']));
$q("UPDATE role_permissions SET allowed = 1 WHERE tenant_id = ? AND role = 'operator' AND resource = 'virtualizor' AND action = 'execute'", [$tid]);
$q('UPDATE virtualizor_servers SET console_enabled = 0 WHERE id = ?', [$sid]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4403 && str_contains((string) ($r['close']['reason'] ?? ''), 'Console access is turned off'), 'the switch off: 4403: ' . json_encode($r['close']));
$q('UPDATE virtualizor_servers SET console_enabled = 1 WHERE id = ?', [$sid]);
$r = $refused($vmB, $admin);
$ok(($r['close']['code'] ?? 0) === 4404 && ($r['close']['reason'] ?? '') === 'VPS not found.', 'tenant B\'s row for the same vpsid, from tenant A: 4404 "VPS not found." (as a missing row): ' . json_encode($r['close']));
$r = $refused(999999, $admin);
$ok(($r['close']['code'] ?? 0) === 4404, 'a row that does not exist: 4404');
$r = $refused($ct, $admin);
$ok(($r['close']['code'] ?? 0) === 4409 && str_contains((string) ($r['close']['reason'] ?? ''), 'no VNC console'), 'an OpenVZ container: 4409: ' . json_encode($r['close']));
$q('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE id = ?', [$vm]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4409 && str_contains((string) ($r['close']['reason'] ?? ''), 'no longer reported'), 'a removed VPS: 4409');
$q('UPDATE virtualizor_vps SET removed_at = NULL WHERE id = ?', [$vm]);
$ok($vncCalls() === $calls0, 'no refusal asked Virtualizor for VNC details (' . ($vncCalls() - $calls0) . ')');
[$a1, $c1, $d1] = $auditCount();
$ok($a1 === $a0 && $c1 === $c0 && $d1 === $d0 + 1 + 7, "each refusal after the session check is one denied line ({$d1} denied)");
$den = $audit('virtualizor.vps.console.denied');
$ok(str_starts_with((string) end($den)['target'], 'vps-row:') && end($den)['username'] === 'vz-admin', 'denied lines name the VPS row and the user');
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The console over Virtualizor\'s noVNC websocket: the relay authenticates, pixels and keys flow, XVP is dropped');
[$a0, $c0, $d0] = $auditCount();
$calls0 = $vncCalls();
$auth0 = count($vncEvents('auth'));
[$c, $status] = $console($vm, $admin);
$ok($c !== null && $status === 101, "upgrade accepted ({$status})") || exit(1);
$name = $c->rfb();
$ok($name === 'stub vps', 'the viewer sees RFB 3.8 with no authentication and the VPS\'s ServerInit: ' . var_export($name, true) . ' ' . substr((string) file_get_contents($relayLog), -800));
$auth = array_slice($vncEvents('auth'), $auth0);
$ok(count($auth) === 1 && $auth[0]['ok'] === true, 'the VNC server saw VNC Authentication with the right password');
$ok(count($apiLines('novnc 101 bridged')) === 1 && $vncCalls() === $calls0 + 1, 'it went through the noVNC websocket (virttoken=101), after one act=vnc call');
$c->send("\x00\x00\x00\x00" . pack('CCCCnnnCCC', 32, 24, 0, 1, 255, 255, 255, 0, 8, 16) . "\0\0\0");
$c->send("\x02\x00" . pack('n', 3) . pack('NNN', 0, 1, 0xFFFFFF21));
$c->send("\x03\x00" . pack('nnnn', 0, 0, 64, 48));
$fb = $c->take(4 + 12 + 64 * 48 * 4, 10);
$ok($fb !== null && substr($fb, 16, 4) === "\xff\x2b\xd6\x00", 'a full update request comes back as 64x48 pixels of the stub\'s colour');
$c->send("\x04\x01\x00\x00" . pack('N', 0x61) . "\x04\x00\x00\x00" . pack('N', 0x61));
$c->send("\xfa\x00\x01\x02");
$c->send("\x05\x00" . pack('nn', 10, 10));
$c->pump(1.5);
$msgs = $vncEvents('msg');
$types = array_column($msgs, 'type');
$ok(count(array_filter($msgs, static fn ($m) => $m['type'] === 4 && $m['keysym'] === 0x61)) === 2, 'the key "a" reached the VPS (down and up)');
$ok(!in_array(250, $types, true) && in_array(5, $types, true) && $c->closed === null, 'the XVP power message (250) never reached the VPS; the pointer did; the session stays open');
$open1 = $audit('virtualizor.vps.console.open');
$det = json_decode((string) end($open1)['details'], true) ?: [];
$ok(count($open1) === $a0 + 1 && end($open1)['target'] === 'vps:101' && ($det['via'] ?? '') === 'relay' && ($det['upstream'] ?? '') === 'novnc' && ($det['server'] ?? '') === 'vz-stub',
    'one open line: vps:101, via relay, upstream novnc, the server: ' . json_encode($det));
$c->close();
usleep(800000);
$close = $audit('virtualizor.vps.console.close');
$det = json_decode((string) (end($close)['details'] ?? '{}'), true) ?: [];
$ok(count($close) === $c0 + 1 && ($det['reason'] ?? '') === 'closed by the viewer' && isset($det['seconds'], $det['bytes_to_guest'], $det['bytes_to_browser']), 'one close line with why, how long and how much: ' . json_encode($det));
$ok($auditCount()[2] === $d0, 'and no denied line');

// ---------------------------------------------------------------------------------------------
$step('Fresh VNC details per connection; a password from an earlier connection no longer opens the VPS');
$calls0 = $vncCalls();
$before = count($issued());
for ($i = 0; $i < 2; $i++) {
    $c = $open($admin);
    $ok($c !== null, "connection {$i} opens");
    $c?->close();
}
$pw = array_slice($issued(), -2);
$ok($vncCalls() === $calls0 + 2 && count($issued()) === $before + 2 && $pw[0] !== $pw[1], 'two connections, two act=vnc calls, two distinct passwords');
$replay = static function (string $password) use ($vncPort): bool {
    $s = stream_socket_client("tcp://127.0.0.1:{$vncPort}", $e, $es, 5);
    stream_set_timeout($s, 5);
    fread($s, 12);
    fwrite($s, "RFB 003.008\n");
    fread($s, 2);
    fwrite($s, "\x02");
    $challenge = '';
    while (strlen($challenge) < 16 && !feof($s)) {
        $challenge .= fread($s, 16 - strlen($challenge));
    }
    fwrite($s, App\Console\VncAuth::response($password, $challenge));
    $res = fread($s, 4);
    fclose($s);
    return $res === "\0\0\0\0";
};
$ok(!$replay($pw[0]) && $replay($currentPw()), 'replaying the earlier password at the VNC port fails; only the latest opens it (the relay always asks afresh)');
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The VNC port when noVNC is off; never a port on another host or outside VNC\'s range');
$setCfg(['_novnc' => 'off']);
$c = $open($admin);
$det = $lastDetail('virtualizor.vps.console.open');
$ok($c !== null && ($det['upstream'] ?? '') === 'vnc', 'noVNC refused (404): the relay reaches the VNC port on the server\'s own address: ' . json_encode($det));
$c?->close();
$conns = count($vncEvents('conn'));
$cfg = json_decode((string) file_get_contents($cfgFile), true);
$setCfg(['_novnc' => 'off', '_vnc' => ['101' => ['host' => '192.0.2.10', 'port' => $vncPort, 'password' => $cfg['_vnc']['101']['password']]]]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'another host') && count($vncEvents('conn')) === $conns,
    'VNC details on another host (192.0.2.10): refused 4502, nothing dialled: ' . json_encode($r['close']));
$setCfg(['_novnc' => 'off', '_vnc' => ['101' => ['host' => '169.254.169.254', 'port' => $vncPort, 'password' => 'x']]]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && count($vncEvents('conn')) === $conns, 'VNC details on the metadata address: refused, nothing dialled: ' . json_encode($r['close']));
$setCfg(['_novnc' => 'off', '_vnc' => ['101' => ['host' => '127.0.0.1', 'port' => 22, 'password' => 'x']]]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'no usable VNC port'), 'a VNC port outside 5900-65535 (22): refused: ' . json_encode($r['close']));
$setCfg(['_vnc' => $baseCfg['_vnc']]);
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Hostile viewer: an oversized frame, an unknown RFB message, a text frame, an unmasked frame');
$hostile = static function (callable $act) use ($open, $admin): ?array {
    $c = $open($admin);
    if ($c === null) {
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
$r = $hostile(static fn (WsClient $c) => $c->send('{"cmd":"stop"}', WebSocket::OP_TEXT));
$ok(($r['code'] ?? 0) === 1003, 'a text frame: closed 1003: ' . json_encode($r));
$r = $hostile(static fn (WsClient $c) => $c->send("\x04\x01\x00\x00\x00\x00\x00\x61", WebSocket::OP_BINARY, false));
$ok(($r['code'] ?? 0) === 1002, 'an unmasked frame: closed 1002: ' . json_encode($r));
$ok(!in_array(77, array_column($vncEvents('msg'), 'type'), true), 'none of it reached the VPS');
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Hostile Virtualizor: credential echoes, a bad handshake, a 64 MiB frame, a refused password');
$noSecret = static fn (string $text) => !str_contains($text, API_KEY) && !str_contains($text, API_PASS) && !str_contains($text, rawurlencode(API_PASS)) && !preg_match('/adminapi(key|pass)=(?!\[red)/', $text);
$setCfg(['_faults' => ['vnc' => 'echo']]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'did not hand out the console') && $noSecret((string) $r['close']['reason']),
    'act=vnc answered with the request (credentials included) echoed: 4502, the reason carries neither key nor pass: ' . json_encode($r['close']));
$setCfg(['_faults' => ['vnc' => 'error']]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502, 'act=vnc refused by the panel: 4502: ' . json_encode($r['close']));
$setCfg(['_faults' => ['vnc' => 'json:{"info":{"port":"5901","password":"' . str_repeat('p', 200) . '"}}']]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'no usable VNC port'), 'a 200-byte VNC password: refused, not used: ' . json_encode($r['close']));
$setCfg(['_novnc' => 'echo', '_vnc' => ['101' => ['host' => '192.0.2.10', 'port' => $vncPort, 'password' => 'echo-pw-' . bin2hex(random_bytes(4))]], '_vnc_rotate' => false]);
$echoPw = (json_decode((string) file_get_contents($cfgFile), true))['_vnc']['101']['password'];
$r = $refused($vm, $admin);
$relayText = (string) file_get_contents($relayLog);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'HTTP 401') && !str_contains($r['all'], $echoPw) && !str_contains($relayText, $echoPw),
    'the noVNC upgrade answered 401 with the VNC password in it: 4502, the password is in neither the reason nor the relay log: ' . json_encode($r['close']));
$det = $lastDetail('virtualizor.vps.console.denied');
$ok(!str_contains(json_encode($det), $echoPw), 'nor in the denied line');
$setCfg(['_vnc' => $baseCfg['_vnc'], '_novnc' => 'garbage']);
$c = $open($admin);
$det = $lastDetail('virtualizor.vps.console.open');
$ok($c !== null && ($det['upstream'] ?? '') === 'vnc', 'a 101 with a bad Sec-WebSocket-Accept is not trusted (the VNC port is used instead): ' . json_encode($det));
$c?->close();
$setCfg(['_novnc' => 'huge']);
[$c] = $console($vm, $admin);
$c?->rfb();
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 1011, 'a 64 MiB frame from the noVNC proxy: refused, closed 1011: ' . json_encode($c?->closed));
$setCfg(['_vnc_faults' => ['frame_echo' => true]]);
[$c] = $console($vm, $admin);
$c?->rfb();
$c?->pump(3);
$lastPw = $currentPw();
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && $noSecret($c->all) && !str_contains($c->all, $lastPw),
    'a frame carrying the API key, pass and VNC password: the session ends (1011), the viewer gets none of them: ' . json_encode($c?->closed));
$setCfg(['_vnc_faults' => ['split_echo' => true]]);
[$c] = $console($vm, $admin);
$c?->rfb();
$c?->pump(3);
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && !str_contains($c->all, substr(API_PASS, 0, 4)), 'the API pass split over two frames: ends (1011), not even its first four characters reach the viewer: ' . json_encode($c?->closed));
$setCfg(['_vnc_faults' => ['partial_echo' => true]]);
[$c] = $console($vm, $admin);
$c?->rfb();
$t0 = microtime(true);
$c?->pump(5);
$ok($c !== null && ($c->closed['code'] ?? 0) === 1011 && !str_contains($c->all, substr(API_PASS, 0, 4)) && microtime(true) - $t0 < 4.5, 'the start of the API pass with nothing after it: held back, then the session ends: ' . json_encode($c?->closed));
$setCfg(['_vnc_faults' => ['rfb_refuse' => true]]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) $r['close']['reason'], 'refused the console password'), 'the VNC server refusing the password: 4502: ' . json_encode($r['close']));
// ---------------------------------------------------------------------------------------------
$step('act=vnc answers: Access Denied names Launch VNC, empty info says VNC enabled, normal has host/port/password');
putenv('HYPERVISOR_ALLOW_LOOPBACK=true');
$vzServer = ['host' => '127.0.0.1', 'key' => API_KEY, 'pass' => API_PASS];
$setCfg([]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? false) === true && ($v['host'] ?? '') === '127.0.0.1' && ($v['port'] ?? 0) === $vncPort && ($v['password'] ?? '') === $currentPw(),
    'normal act=vnc answer: host, port and the current VNC password: ' . json_encode($v));

$setCfg(['_faults' => ['vnc' => 'json:{"title":"Virtualizor","info":{}}']]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? true) === false && str_contains((string) ($v['error'] ?? ''), 'is VNC enabled for this VPS') && !str_contains((string) ($v['error'] ?? ''), 'Launch VNC'),
    'clean success with an empty info block: the "is VNC enabled" wording: ' . json_encode($v));

$accessDeniedBody = '{"title":"Access Denied","fatal_error_text":"You do not have enough access privileges for this page."}';
$wantPermission = 'Grant Launch VNC in Virtualizor admin (API key user permissions): "You do not have enough access privileges for this page."';
$setCfg(['_faults' => ['vnc' => 'json:' . $accessDeniedBody]]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? true) === false && ($v['error'] ?? '') === $wantPermission && strlen($wantPermission) <= 123,
    'Access Denied shape: a permission error naming Launch VNC, where to grant it and quoting the server: ' . json_encode($v));

$setCfg(['_faults' => ['vnc' => 'json:{"title":"Virtualizor","msg":"Access Denied: you lack the privileges to launch VNC"}']]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? true) === false && str_contains((string) ($v['error'] ?? ''), 'Launch VNC') && str_contains((string) ($v['error'] ?? ''), 'you lack the privileges'),
    'an explicit access-denied message: also reported as Launch VNC: ' . json_encode($v));

$setCfg(['_faults' => ['vnc' => 'json:{"error":["You do not have enough access privileges for this page."]}']]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? true) === false && str_contains((string) ($v['error'] ?? ''), 'Launch VNC') && str_contains((string) ($v['error'] ?? ''), 'You do not have enough access privileges for this page.'),
    'an explicit error field with an access refusal: also reported as Launch VNC: ' . json_encode($v));

$setCfg(['_faults' => ['vnc' => 'json:{"title":"Access Denied","fatal_error_text":"Denied for key ' . API_KEY . ' pass ' . API_PASS . '"}']]);
$v = \App\Virtualizor\Client::vnc($vzServer, '101');
$ok(($v['ok'] ?? true) === false && $noSecret((string) ($v['error'] ?? '')) && str_contains((string) ($v['error'] ?? ''), '[redacted]'),
    'the quoted server message is scrubbed of the API key and pass: ' . json_encode($v));

$setCfg(['_faults' => ['vnc' => 'json:' . $accessDeniedBody]]);
$r = $refused($vm, $admin);
$den = $lastDetail('virtualizor.vps.console.denied');
$ok(($r['close']['code'] ?? 0) === 4502 && ($r['close']['reason'] ?? '') === $wantPermission && ($den['reason'] ?? '') === $wantPermission,
    'relay: 4502 with the full Launch VNC reason on the page close and the audit .denied line: ' . json_encode(['close' => $r['close'], 'denied' => $den]));
$ok(!str_contains(json_encode($den), 'is VNC enabled') && $noSecret(json_encode($den)), 'the denied line names Launch VNC, not VNC enabled, and carries no credential');

$setCfg(['_faults' => ['vnc' => 'json:{"title":"Virtualizor","info":{}}']]);
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && str_contains((string) ($r['close']['reason'] ?? ''), 'is VNC enabled for this VPS'),
    'relay with clean success and empty info: still the "is VNC enabled" wording: ' . json_encode($r['close']));

$setCfg(['_faults' => ['vnc' => 'json:' . $accessDeniedBody], '_novnc' => 'off']);
$vncConns0 = count($vncEvents('conn'));
$r = $refused($vm, $admin);
$ok(($r['close']['code'] ?? 0) === 4502 && ($r['close']['reason'] ?? '') === $wantPermission && count($vncEvents('conn')) === $vncConns0,
    'fallback (noVNC off) with Launch VNC refused: the permission reason, no VNC port dialled: ' . json_encode($r['close']));

$setCfg(['_novnc' => 'forbidden']);
$c = $open($admin);
$det = $lastDetail('virtualizor.vps.console.open');
$ok($c !== null && ($det['upstream'] ?? '') === 'vnc', 'noVNC refusing with 403: the relay falls back to the VNC port: ' . json_encode($det));
$c?->close();

$setCfg([]);
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('Re-checks: sign-out, the switch turned off, the grant revoked and the VPS removed end an open console');
$s2 = $login('vz-admin2');
$c = $open($s2);
$ok($c !== null, 'a second admin opens a console') || exit(1);
$r = $http('POST', '/api/auth/logout', [], $s2);
$c->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'session ended'), "signing out ({$r['status']}) closes it within a re-check: " . json_encode($c->closed));
usleep(300000);
$last = $audit('virtualizor.vps.console.close');
$ok(str_contains((string) end($last)['details'], 'session ended') && end($last)['username'] === 'vz-admin2', 'the close line names the user and why');
$c = $open($admin);
$q('UPDATE virtualizor_servers SET console_enabled = 0 WHERE id = ?', [$sid]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'Console access is turned off'), 'turning the switch off ends it: ' . json_encode($c?->closed));
$q('UPDATE virtualizor_servers SET console_enabled = 1 WHERE id = ?', [$sid]);
$operator = $login('vz-operator');
$c = $open($operator);
$ok($c !== null, 'an operator with a virtualizor execute grant opens a console');
$q("UPDATE role_permissions SET allowed = 0 WHERE tenant_id = ? AND role = 'operator' AND resource = 'virtualizor' AND action = 'execute'", [$tid]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401 && str_contains((string) $c->closed['reason'], 'cannot open consoles'), 'revoking the grant ends it: ' . json_encode($c?->closed));
$q("UPDATE role_permissions SET allowed = 1 WHERE tenant_id = ? AND role = 'operator' AND resource = 'virtualizor' AND action = 'execute'", [$tid]);
$c = $open($admin);
$q('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE id = ?', [$vm]);
$c?->pump(5);
$ok(($c->closed['code'] ?? 0) === 4401, 'the VPS vanishing from Virtualizor ends it');
$q('UPDATE virtualizor_vps SET removed_at = NULL WHERE id = ?', [$vm]);
$resetLimits();

// ---------------------------------------------------------------------------------------------
$step('The rate limit: the button and the relay share the user\'s action budget');
$s3 = $login('vz-admin3');
$limited = null;
for ($i = 1; $i <= 22; $i++) {
    $r = $http('POST', "/api/virtualizor/guests/{$vm}/console", [], $s3);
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
$r = $http('POST', "/api/virtualizor/guests/{$vm}/console", [], $admin);
$ok($r['status'] === 200 && ($r['json']['console'] ?? false) === true && ($r['json']['relay'] ?? false) === true && ($r['json']['url'] ?? '') === "/console/virtualizor/{$vm}",
    'relay up, a KVM VPS: the button opens the panel\'s console page: ' . $r['body']);
$ok($noSecret($r['body']) && !str_contains($r['body'], 'password'), 'the answer carries no credential and no VNC password');
$btn = $audit('virtualizor.vps.console');
$ok(str_contains((string) end($btn)['details'], '"opened":"relay"'), 'the click is audited as opened through the relay');
$r = $http('POST', "/api/virtualizor/guests/{$vzk}/console", [], $admin);
$ok(($r['json']['relay'] ?? false) === true && ($r['json']['url'] ?? '') === "/console/virtualizor/{$vzk}", 'a Virtuozzo KVM (vzk) VPS is a VM: the button opens the relay console: ' . $r['body']);
$r = $http('POST', "/api/virtualizor/guests/{$ct}/console", [], $admin);
$ok($r['status'] === 200 && ($r['json']['relay'] ?? true) === false && str_contains((string) ($r['json']['reason'] ?? ''), 'no VNC console') && str_starts_with((string) ($r['json']['url'] ?? ''), 'https://127.0.0.1:4085/'),
    'a container: Virtualizor\'s SSO session or its page, with why: ' . $r['body']);
$page = $http('GET', "/console/virtualizor/{$vm}", null, $admin, []);
$csp = implode("\n", array_filter($page['headers'], static fn ($h) => stripos($h, 'Content-Security-Policy:') === 0));
$ok($page['status'] === 200 && str_contains($page['body'], 'data-ws="/console-relay/virtualizor/' . $vm . '"') && str_contains($page['body'], 'data-provider="Virtualizor"')
    && str_contains($page['body'], 'VPS 101 on vz-stub') && str_contains($page['body'], 'web-&lt;b&gt;1&lt;/b&gt;') && !str_contains($page['body'], '<b>1</b>'), 'the console page: the relay path, the provider, the VPS name escaped');
$ok(str_contains($csp, "script-src 'self'") && str_contains($csp, "connect-src 'self' wss://127.0.0.1:{$appPort} ws://127.0.0.1:{$appPort}") && str_contains($csp, "frame-ancestors 'none'"), 'its CSP allows scripts and websockets from this origin only: ' . $csp);
$ok($noSecret($page['body']) && !str_contains($page['body'], $currentPw()), 'the page carries no credential and no VNC password');
$r = $http('GET', "/console/virtualizor/{$vm}", null, null, []);
$ok($r['status'] === 302 && in_array('Location: /login', $r['headers'], true), "signed out: the page sends you to sign in ({$r['status']})");
$r = $http('GET', "/console/virtualizor/{$vmB}", null, $admin, []);
$ok($r['status'] === 200 && str_contains($r['body'], 'data-error="VPS not found."') && str_contains($r['body'], 'data-ws=""') && !str_contains($r['body'], 'b-vps'), 'tenant B\'s VPS: a page that says not found and leaks nothing');
$r = $http('GET', "/console/virtualizor/{$vm}", null, $viewer, []);
$ok($r['status'] === 200 && str_contains($r['body'], 'cannot open consoles') && str_contains($r['body'], 'data-ws=""'), 'a viewer: the page says why, no websocket path');
$r = $http('GET', "/console/virtualizor/{$vm}", null, $admin, []);
$ok(str_contains($r['body'], 'Open in Virtualizor') || str_contains($r['body'], 'data-fallback="https://127.0.0.1:4085/'), 'the page links the VPS in Virtualizor as its fallback');

proc_terminate($procs[$relayProc]);
for ($i = 0; $i < 50 && $up($relayPort); $i++) {
    usleep(100_000);
}
$r = $http('POST', "/api/virtualizor/guests/{$vm}/console", [], $admin);
$ok($r['status'] === 200 && ($r['json']['relay'] ?? true) === false && str_contains((string) ($r['json']['reason'] ?? ''), 'relay is not running') && str_starts_with((string) ($r['json']['url'] ?? ''), 'https://127.0.0.1:4085/'),
    'relay stopped: the button falls back to Virtualizor\'s SSO, with why: ' . $r['body']);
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
    exec(escapeshellarg($nginx) . ' -e ' . escapeshellarg("{$tmp}/ng/error.log") . ' -p ' . escapeshellarg("{$tmp}/ng") . ' -c ' . escapeshellarg("{$tmp}/ng/nginx.conf") . ' 2>&1', $o, $rc);
    for ($i = 0; $i < 50 && !$up($ngPort); $i++) {
        usleep(100_000);
    }
    $nginxPid = (int) @file_get_contents("{$tmp}/ng/nginx.pid") ?: null;
    $s = @stream_socket_client("tcp://127.0.0.1:{$ngPort}", $e, $es, 5);
    $host = "127.0.0.1:{$ngPort}";
    fwrite($s, "GET /console-relay/virtualizor/{$vm} HTTP/1.1\r\nHost: {$host}\r\nOrigin: http://{$host}\r\nCookie: {$admin}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        . 'Sec-WebSocket-Key: ' . WebSocket::newKey() . "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
    $head = WebSocket::readHead($s, 16384, 30);
    $c = $head !== null && str_starts_with($head[0], 'HTTP/1.1 101') ? new WsClient($s, $head[1]) : null;
    $ok($c !== null && $c->rfb() === 'stub vps', 'a Virtualizor console through nginx opens (the shipped block needs no change)');
    $c?->close();
}

// ---------------------------------------------------------------------------------------------
$step('No API key, pass or VNC password anywhere it could leak');
$passwords = array_values(array_filter(array_merge($issued(), [$echoPw, 'first-pw']), static fn ($p) => strlen((string) $p) >= 6));
$needles = array_merge([API_KEY, API_PASS, rawurlencode(API_KEY)], $passwords);
$ok(count($passwords) > 8, count($passwords) . ' VNC passwords were issued during the run');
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
    if (str_contains($auditText, $n)) {
        $leaks[] = 'audit_log';
        break;
    }
}
$ok($leaks === [], 'none in the app log, the relay log, storage/logs, nginx\'s logs or the audit log: ' . json_encode(array_values(array_unique($leaks))));

$step('Unit: the Admin API allowlist for act=vnc');
$C = App\Virtualizor\Client::class;
$ok($C::allowedCall(['act' => 'vnc', 'novnc' => '101']) && !$C::allowedCall(['act' => 'vnc', 'novnc' => '0']) && !$C::allowedCall(['act' => 'vnc', 'novnc' => '1 OR 1'])
    && !$C::allowedCall(['act' => 'vnc', 'novnc' => '101', 'launch' => 1]) && !$C::allowedCall(['act' => 'vnc']) && !$C::allowedCall(['act' => 'vncpass', 'vpsid' => '101'])
    && !$C::allowedCall(['act' => 'deletevs', 'delete' => '101']) && !$C::allowedCall(['act' => 'vs', 'action' => 'delete', 'vpsid' => '101']),
    'act=vnc with one VPS id and nothing else is allowed; changing the VNC password and every destructive call stay refused');

$guardNew = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($guardNew, 'TenantScopeError'), 'the tenant guard logged no TenantScopeError');
$appErr = (string) @file_get_contents("{$tmp}/app.log");
$ok(!preg_match('/PHP (Fatal|Warning)|Uncaught/', $appErr) && !preg_match('/\] error:|Uncaught|Fatal|Warning/', (string) file_get_contents($relayLog)), 'no PHP warning or error in the app or the relay: ' . substr((string) file_get_contents($relayLog), 0, 400));

echo "\n" . ($failures ? count($failures) . " of {$checks} checks failed." : "{$checks} checks, 0 failed.") . "\n";
exit($failures ? 1 : 0);
