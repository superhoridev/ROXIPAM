<?php

declare(strict_types=1);

/*
 * Proxmox VE end to end, against tests/fake-proxmox.php (a fake /api2/json over self-signed TLS)
 * and the real app (php -S, tenant guard enforcing), on a fresh database:
 *
 *   add a server in the UI API (Test: a bad secret is a 401 with the documented message, TLS
 *   verification on fails on the self-signed certificate with its message, the good token works);
 *   the secret is sealed at rest and never returned -> sync: 2 nodes, 3 VMs and 2 containers (the
 *   template skipped), addresses from the guest agent, the LXC config (the NIC bridged to nothing
 *   ignored) and cloud-init, loopback/link-local dropped, IPs linked or added inside the subnet, the
 *   IP no subnet owns flagged "not in IPAM"; Virtualizor pages see none of it -> power actions
 *   (a token without VM.PowerMgmt gets a 403 naming the privilege and where to grant it) and the
 *   console link (no VM.Console: the guest page instead) -> an operator IP override -> a 500, a
 *   timeout, a cut-off and a non-JSON answer each fail the sync with the error visible and change
 *   no row; a 500 on one guest mid-sync makes it incomplete and removes or orphans nothing -> the
 *   guest disappears: removed, its IP flagged orphaned, listed, resolved -> an IP linked to a
 *   Virtualizor VPS is not taken over -> the worker schedules the sync -> removing the server
 *   unlinks its IPs. Around those: an empty cluster reads as ok with no warning; a token without
 *   VM.Audit (an empty list, HTTP 200) fails as a permission problem naming the privilege and the
 *   pveum fix, touches no row and keeps the counters; a failing /access/permissions with guests
 *   stored is incomplete; no Sys.Audit and no guest-agent privilege are warnings; an empty list
 *   with VM.Audit keeps the stored guests behind the guard; server-row counters always count the
 *   stored rows. Finally the guard log holds no TenantScopeError.
 *
 *   scripts/check-proxmox.sh             (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/proxmox-e2e.php            (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Support\TenantGuard;

const PASSWORD = 'proxmox-e2e-pass-1';
const SECRET = '11111111-2222-4333-8444-555555555555';
const RO_SECRET = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const NARROW_SECRET = '33333333-4444-4555-8666-777777777777';
const NOAGENT_SECRET = '55555555-6666-4777-8888-999999999999';
const NOSYS_SECRET = '77777777-8888-4999-8aaa-bbbbbbbbbbbb';
const SCOPED_SECRET = '99999999-aaaa-4bbb-8ccc-dddddddddddd';
const NONPROP_SECRET = 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff';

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
$existing = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ' . $pdo->quote($dbName))->fetchColumn();
if ($existing > 0) {
    fwrite(STDERR, "Refusing to run: database `{$dbName}` already has {$existing} tables. Point DB_DATABASE at a missing or empty database.\n");
    exit(1);
}
$q = static function (string $sql, array $params = []) use ($pdo, $dbName): PDOStatement {
    $pdo->exec('USE `' . $dbName . '`');
    $st = $pdo->prepare($sql);
    $st->execute($params);
    return $st;
};
$secretKey = base64_encode(random_bytes(32));
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => $secretKey, 'APP_KEY' => base64_encode(random_bytes(32)), 'PROXMOX_TIMEOUT' => '2', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
$sh = static function (string $command, ?string $stdin = null, array $env = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($env + $appEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;
$tmp = sys_get_temp_dir() . '/roxipam-pve-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin, one subnet 192.0.2.0/24 with 192.0.2.10 already recorded');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php pve-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$q("INSERT INTO subnets (tenant_id, cidr, name) VALUES (?, '192.0.2.0/24', 'TEST-NET-1')", [$tid]);
$subnet = (int) $pdo->lastInsertId();
$q("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname) VALUES (?, ?, '192.0.2.10', 'free', '')", [$tid, $subnet]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '0') ON DUPLICATE KEY UPDATE value = '0'", [$tid]);

// ---------------------------------------------------------------------------------------------
$step('Start the fake Proxmox API and the app');
$probe = stream_socket_server('tcp://127.0.0.1:0');
$fakePort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$state = "{$tmp}/state.json";
$reqLog = "{$tmp}/requests.log";
$fake = proc_open(
    [PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$fakePort}", "--state={$state}", "--log={$reqLog}", '--init'],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/fake.out", 'a'], 2 => ['file', "{$tmp}/fake.out", 'a']],
    $fakePipes,
    $root
);
$appProbe = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) substr((string) strrchr((string) stream_socket_get_name($appProbe, false), ':'), 1);
fclose($appProbe);
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$server = proc_open(
    'exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']],
    $serverPipes,
    $root
);
register_shutdown_function(static function () use ($server, $fake, $tmp): void {
    foreach ([$server, $fake] as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});
for ($i = 0; $i < 200 && (!@fsockopen('127.0.0.1', $port) || !@fsockopen('127.0.0.1', $fakePort)); $i++) {
    usleep(100_000);
}
$ok(@fsockopen('127.0.0.1', $port) !== false && @fsockopen('127.0.0.1', $fakePort) !== false,
    "the app answers on {$port} and the fake Proxmox API on {$fakePort}: " . substr((string) @file_get_contents("{$tmp}/app.log") . (string) @file_get_contents("{$tmp}/fake.out"), 0, 800)) || exit(1);

$cookie = null;
$http = static function (string $method, string $path, ?array $body = null, int $timeout = 60) use ($base, &$cookie): array {
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $ctx = stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body),
        'ignore_errors' => true, 'timeout' => $timeout, 'follow_location' => 0,
    ]]);
    $started = microtime(true);
    $resp = @file_get_contents($base . $path, false, $ctx);
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'json' => json_decode((string) $resp, true), 'secs' => microtime(true) - $started];
};
$r = $http('POST', '/api/auth/login', ['username' => 'pve-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200 && $cookie !== null, "admin logs in ({$r['status']})") || exit(1);
$setState = static function (callable $fn) use ($state): void {
    $s = json_decode((string) file_get_contents($state), true);
    $fn($s);
    file_put_contents($state, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
};
$form = static fn (array $over = []) => $over + [
    'name' => 'pve-lab', 'host' => "127.0.0.1:{$fakePort}", 'token_id' => 'roxipam@pve!sync', 'secret' => SECRET, 'verify_tls' => false,
];

// ---------------------------------------------------------------------------------------------
$step('Add the server: Test (401, TLS verify on, good token), create, the secret stays sealed');
$r = $http('POST', '/api/proxmox/servers/test', $form(['secret' => '99999999-0000-4000-8000-000000000000']));
$ok($r['status'] === 200 && ($r['json']['ok'] ?? true) === false && str_contains((string) ($r['json']['error'] ?? ''), 'HTTP 401')
    && str_contains((string) $r['json']['error'], 'user@realm!tokenid'), 'a bad secret: HTTP 401 with the token-ID hint: ' . ($r['json']['error'] ?? $r['body']));
$r = $http('POST', '/api/proxmox/servers/test', $form(['verify_tls' => true]));
$ok(($r['json']['ok'] ?? true) === false && str_contains((string) ($r['json']['error'] ?? ''), 'TLS certificate check failed')
    && str_contains((string) $r['json']['error'], 'self-signed'), 'verify on against the self-signed certificate: ' . ($r['json']['error'] ?? $r['body']));
$r = $http('POST', '/api/proxmox/servers/test', $form());
$ok(($r['json']['ok'] ?? false) === true && $r['json']['guests'] === 5 && $r['json']['nodes'] === 2, 'the good token answers: 5 guests on 2 nodes: ' . $r['body']);
$r = $http('POST', '/api/proxmox/servers', $form(['token_id' => 'not-a-token']));
$ok($r['status'] === 422, "a malformed token ID is refused ({$r['status']})");
$r = $http('POST', '/api/proxmox/servers', $form());
$ok($r['status'] === 201, "server added ({$r['status']} {$r['body']})") || exit(1);
$sid = (int) $r['json']['id'];
$row = $q('SELECT * FROM virtualizor_servers WHERE id = ?', [$sid])->fetch();
$ok($row['provider'] === 'proxmox' && $row['source'] === 'ui' && $row['token_name'] === 'roxipam@pve!sync' && (int) $row['api_port'] === $fakePort && (int) $row['verify_tls'] === 0,
    'stored as provider proxmox with port, token ID and verify off');
$ok(str_starts_with((string) $row['credentials'], 'v1:') && !str_contains((string) $row['credentials'], SECRET), 'the secret is sealed (v1:), not stored in clear');
$r = $http('GET', '/api/proxmox/servers');
$ok($r['status'] === 200 && !str_contains($r['body'], SECRET) && ($r['json']['servers'][0]['token_id'] ?? '') === 'roxipam@pve!sync', 'the server list shows the token ID and never the secret');
$r = $http('POST', '/api/proxmox/servers', $form(['name' => 'pve-lab']));
$ok($r['status'] === 409, "the same name twice is refused ({$r['status']})");

// ---------------------------------------------------------------------------------------------
$step('A genuinely empty cluster reads as empty: ok, 0 guests, no permission warning');
$fixtureGuests = json_decode((string) file_get_contents($state), true)['guests'];
$setState(static function (array &$s): void { $s['guests'] = []; });
file_put_contents($reqLog, '');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok($r['status'] === 200 && ($srv['status'] ?? '') === 'ok' && $srv['guests'] === 0 && $srv['error'] === null && $srv['problem'] === null && $srv['guard'] === null
    && $srv['warnings'] === [] && $srv['empty'] === 'confirmed', 'an empty cluster with VM.Audit: ok, 0 guests, no error, guard or warning: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'guests', 'error', 'problem', 'guard', 'warnings', 'empty']))));
$ok(str_contains((string) file_get_contents($reqLog), 'GET /api2/json/access/permissions 200'), 'the empty list was checked against /access/permissions');
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok(($list['last_sync_status'] ?? '') === 'ok' && $list['guest_count'] === 0 && $list['last_sync_error'] === null && ($list['last_sync_summary']['guard'] ?? null) === null
    && (int) $q('SELECT vps_count FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() === 0, 'the server row reads 0 guests, OK, with nothing to explain');
$setState(static function (array &$s): void { $s['faults'] = ['GET /access/permissions' => '500']; });
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && $srv['problem'] === null && $srv['empty'] === 'unchecked' && str_contains((string) ($srv['warnings'][0] ?? ''), 'permissions could not be checked')
    && str_contains((string) $srv['warnings'][0], 'VM.Audit on /vms'), 'nothing stored and the permission check failing: still ok, with a warning that says it could not tell: ' . json_encode($srv['warnings'] ?? null));
$ok((int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox'", [$tid])->fetchColumn() === 0, 'no notification for an empty cluster');
$setState(static function (array &$s) use ($fixtureGuests): void { $s['faults'] = []; $s['guests'] = $fixtureGuests; });

// ---------------------------------------------------------------------------------------------
$step('Sync: nodes, guests, IP discovery, links, "not in IPAM"');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok($r['status'] === 200 && ($srv['status'] ?? '') === 'ok', "sync ok ({$r['status']} " . substr($r['body'], 0, 400) . ')');
$ok(($srv['guests'] ?? 0) === 5 && $srv['qemu'] === 3 && $srv['lxc'] === 2 && $srv['templates'] === 1 && count($srv['nodes']) === 2, '5 guests (3 VMs, 2 CTs), the template skipped, 2 nodes');
$g = [];
foreach ($q('SELECT * FROM virtualizor_vps WHERE server_id = ? ORDER BY CAST(vpsid AS UNSIGNED)', [$sid])->fetchAll() as $v) {
    $g[$v['vpsid']] = $v;
}
$ok(array_keys($g) === [100, 101, 102, 200, 201], 'guest records 100, 101, 102, 200, 201: ' . implode(',', array_keys($g)));
$src = array_map(static fn ($v) => $v['ip_source'], $g);
$ok($src === [100 => 'agent', 101 => 'none', 102 => 'cloud-init', 200 => 'lxc-config', 201 => 'lxc-config'], 'IP sources agent / none / cloud-init / lxc-config / lxc-config: ' . json_encode($src));
$ok((int) $g[100]['ip_complete'] === 1 && (int) $g[101]['ip_complete'] === 0 && (int) $g[102]['ip_complete'] === 0 && (int) $g[200]['ip_complete'] === 1,
    'complete address sets: the agent and a static container, not a guest without an agent, nor a stopped one whose agent may know more than cloud-init');
$ok($g[100]['ipv4'] === '["192.0.2.10"]' && $g[100]['ipv6'] === '["2001:db8::10"]', 'agent: loopback and link-local dropped (' . $g[100]['ipv4'] . ' ' . $g[100]['ipv6'] . ')');
$ok($g[200]['ipv4'] === '["192.0.2.30"]' && $g[200]['ipv6'] === '["2001:db8::30"]', 'LXC: the static NIC counted, the NIC bridged to nothing ignored');
$ok($g[101]['tags'] === 'db,prod' && $g[101]['pool'] === 'production' && $g[101]['node'] === 'pve1' && $g[102]['state'] === 'stopped' && $g[100]['state'] === 'running', 'tags, pool, node and state recorded');
$ok((int) $g[100]['cores'] === 4 && (int) $g[100]['ram_mb'] === 4096 && (float) $g[100]['disk_gb'] === 40.0, 'cores, memory and disk recorded');
$links = static fn () => array_column($q("SELECT ip, CONCAT(vmid, '@', virt_server_id, IF(virt_orphaned_at IS NULL, '', '!orphan')) AS l FROM ip_addresses WHERE tenant_id = ? AND vmid IS NOT NULL ORDER BY ip", [$tid])->fetchAll(), 'l', 'ip');
$ok($links() === ['192.0.2.10' => "100@{$sid}", '192.0.2.20' => "102@{$sid}", '192.0.2.30' => "200@{$sid}"], 'links: the existing 192.0.2.10 linked, 192.0.2.20 and .30 added and linked: ' . json_encode($links()));
$ip10 = $q("SELECT status, os, virtualizor_link FROM ip_addresses WHERE ip = '192.0.2.10'")->fetch();
$ok($ip10['status'] === 'free' && $ip10['os'] === 'linux' && str_contains((string) $ip10['virtualizor_link'], ":{$fakePort}/#v1:0:=qemu%2F100"), 'a linked IP keeps its status (reachability is the scanner\'s), os linux, linked to the guest page: ' . json_encode($ip10));
$ok((int) $q("SELECT COUNT(*) FROM ip_addresses WHERE ip = '198.51.100.50'")->fetchColumn() === 0 && $srv['skipped'] === 1
    && ($srv['unowned'][0]['ip'] ?? '') === '198.51.100.50', 'the IP no subnet owns is not added, and is listed as unowned');
$r = $http('GET', '/api/proxmox/guests');
$byId = array_column($r['json']['guests'] ?? [], null, 'vpsid');
$ok(($byId['201']['addresses'][0]['state'] ?? '') === 'unowned' && ($byId['201']['unowned'] ?? 0) === 1, 'the guest list flags 198.51.100.50 "not in IPAM"');
$ok(($byId['100']['addresses'][0]['state'] ?? '') === 'linked' && ($byId['100']['linked_ips'] ?? 0) === 1 && ($byId['101']['tags'] ?? []) === ['db', 'prod'], 'the guest list shows 192.0.2.10 linked and the tags');
$ok(!str_contains($r['body'], SECRET), 'the guest list carries no secret');
$ipId = (int) $q("SELECT id FROM ip_addresses WHERE ip = '192.0.2.10'")->fetchColumn();
$r = $http('GET', "/api/proxmox/ips/{$ipId}");
$ok(($r['json']['linked'] ?? false) === true && ($r['json']['guest']['vps_name'] ?? '') === 'web-agent', 'the IP detail panel shows the guest');
foreach (['/api/virtualizor/servers' => 'pve-lab', '/api/virtualizor/vps' => 'web-agent', '/api/virtualizor/synced' => '192.0.2.10'] as $path => $needle) {
    $r = $http('GET', $path);
    $ok($r['status'] === 200 && !str_contains($r['body'], $needle), "Virtualizor {$path} shows nothing of Proxmox");
}
$r = $http('GET', "/api/virtualizor/ips/{$ipId}");
$ok(($r['json']['linked'] ?? true) === false, 'the Virtualizor panel of a Proxmox-linked IP stays hidden');

// ---------------------------------------------------------------------------------------------
$step('Power and console are off on a new server until an admin turns them on');
$guestId = static fn (string $vmid) => (int) $q('SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$sid, $vmid])->fetchColumn();
$fakeStatus = static fn (int $vmid) => array_column(json_decode((string) file_get_contents($state), true)['guests'], 'status', 'vmid')[$vmid] ?? null;
$reqs = static fn (string $needle = '') => count(array_filter(explode("\n", (string) @file_get_contents($reqLog)), static fn ($l) => $l !== '' && ($needle === '' || str_contains($l, $needle))));
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok(($list['power_enabled'] ?? null) === false && ($list['console_enabled'] ?? null) === false, 'a new server lists power and console as off');
$ok((int) $q('SELECT power_enabled + console_enabled FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() === 0, 'both switches are 0 in the row');
$before = $reqs();
$r = $http('POST', '/api/proxmox/guests/' . $guestId('102') . '/power', ['action' => 'start']);
$ok($r['status'] === 403 && str_contains((string) ($r['json']['error'] ?? ''), 'Power controls are turned off'), "power is refused while the switch is off ({$r['status']} " . ($r['json']['error'] ?? '') . ')');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok($r['status'] === 403 && str_contains((string) ($r['json']['error'] ?? ''), 'Console access is turned off'), "console is refused while the switch is off ({$r['status']})");
$ok($reqs() === $before && $fakeStatus(102) === 'stopped', 'nothing reached Proxmox and 102 is still stopped');
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail');
$ok($r['status'] === 200 && ($r['json']['controls']['power']['allowed'] ?? true) === false && str_contains((string) ($r['json']['controls']['power']['reason'] ?? ''), 'turned off')
    && ($r['json']['controls']['console']['allowed'] ?? true) === false, 'the detail panel shows power and console as off, with the reason');
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['secret' => '', 'power_enabled' => true]));
$row = $q('SELECT power_enabled, console_enabled FROM virtualizor_servers WHERE id = ?', [$sid])->fetch();
$ok($r['status'] === 200 && (int) $row['power_enabled'] === 1 && (int) $row['console_enabled'] === 0, 'the edit form turns power on alone (console stays off): ' . json_encode($row));
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['secret' => '', 'console_enabled' => true]));
$row = $q('SELECT power_enabled, console_enabled FROM virtualizor_servers WHERE id = ?', [$sid])->fetch();
$ok($r['status'] === 200 && (int) $row['power_enabled'] === 1 && (int) $row['console_enabled'] === 1, 'a later edit that leaves power out keeps it on and turns console on');
$audit = json_decode((string) $q("SELECT details FROM audit_log WHERE action = 'proxmox.server.update' ORDER BY id DESC LIMIT 1")->fetchColumn(), true);
$ok(($audit['power_enabled'] ?? null) === true && ($audit['console_enabled'] ?? null) === true, 'the server update audit names both switches');

$step('Power actions and the console link');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('102') . '/power', ['action' => 'start']);
$ok($r['status'] === 200 && ($r['json']['ok'] ?? false) && $fakeStatus(102) === 'running' && ($r['json']['state'] ?? '') === 'running', "start 102: sent and running ({$r['status']} {$r['body']})");
$r = $http('POST', '/api/proxmox/guests/' . $guestId('200') . '/power', ['action' => 'reboot']);
$ok($r['status'] === 200 && ($r['json']['ok'] ?? false), 'reboot the LXC 200');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('200') . '/power', ['action' => 'destroy']);
$ok($r['status'] === 422, "an unknown action is refused ({$r['status']})");
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok($r['status'] === 200 && ($r['json']['console'] ?? true) === false && ($r['json']['url'] ?? '') === "https://127.0.0.1:{$fakePort}/#v1:0:=qemu%2F100:4:::::::"
    && ($r['json']['reason'] ?? '') === 'the console relay is not running on this ROXIPAM server' && ($r['json']['relay'] ?? true) === false && str_contains((string) ($r['json']['message'] ?? ''), 'console relay or a Proxmox login'),
    'console with VM.Console and the relay down: the guest\'s page in the Proxmox UI (never the viewer that 401s), with the one-line why: ' . $r['body']);
$ok(!str_contains($r['body'], 'console=kvm') && !str_contains($r['body'], 'novnc'), 'the answer never points at Proxmox\'s console viewer');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('200') . '/console');
$ok(($r['json']['console'] ?? true) === false && ($r['json']['url'] ?? '') === "https://127.0.0.1:{$fakePort}/#v1:0:=lxc%2F200:4:::::::" && !str_contains($r['body'], 'xtermjs') && ($r['json']['reason'] ?? '') === 'container consoles are not relayed', 'console of an LXC: its page in the Proxmox UI too, and the why');
$ok(!array_key_exists('ticket', $r['json'] ?? []) && !str_contains($r['body'], 'PVEVNC') && !str_contains($r['body'], 'vncticket'), 'the console answer carries no ticket');
$before = $reqs('vncproxy');
$http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok($reqs('vncproxy') === $before + 2, 'every click mints a fresh ticket: two clicks, two vncproxy requests (' . ($reqs('vncproxy') - $before) . ')');
$audit = $q("SELECT * FROM audit_log WHERE action = 'proxmox.guest.console' ORDER BY id DESC LIMIT 1")->fetch();
$det = json_decode((string) ($audit['details'] ?? ''), true) ?: [];
$ok($audit && $audit['target'] === 'guest:100' && ($det['console'] ?? null) === false && ($det['opened'] ?? '') === 'proxmox-ui' && ($det['ticket_ok'] ?? null) === true, 'the console is audited: guest, server, what opened, whether the token may open a console');
$setState(static function (array &$s): void { $s['faults'] = ['POST /nodes/pve1/qemu/100/vncproxy' => 'json:{"data":{"port":"5900","user":"x"}}']; });
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok(($r['json']['console'] ?? true) === false && str_contains((string) $r['json']['url'], '#v1:0:=qemu%2F100') && str_contains((string) ($r['json']['reason'] ?? ''), 'no console ticket'),
    'an answer without a ticket: the guest page, with the reason: ' . $r['body']);
$setState(static function (array &$s): void { $s['faults'] = ['POST /nodes/pve1/qemu/100/vncproxy' => '401']; });
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok($r['status'] === 200 && ($r['json']['console'] ?? true) === false && str_contains((string) $r['json']['url'], '#v1:0:=qemu%2F100') && ($r['json']['reason'] ?? '') !== '',
    'an expired or refused ticket (401): the guest page, with the reason: ' . $r['body']);
$setState(static function (array &$s): void { $s['faults'] = []; });
$leaks = [];
foreach (array_merge(["{$tmp}/app.log", $reqLog], glob($root . '/storage/logs/*') ?: []) as $f) {
    if (is_file($f) && str_contains((string) file_get_contents($f), 'PVEVNC')) {
        $leaks[] = basename($f);
    }
}
$leaks = array_merge($leaks, $q("SELECT CONCAT('audit ', id) FROM audit_log WHERE details LIKE '%PVEVNC%' OR target LIKE '%PVEVNC%'")->fetchAll(PDO::FETCH_COLUMN),
    $q("SELECT CONCAT('guest ', id) FROM virtualizor_vps WHERE stats_cache LIKE '%PVEVNC%' OR notes LIKE '%PVEVNC%'")->fetchAll(PDO::FETCH_COLUMN));
$ok($leaks === [], 'no console ticket in the app log, the request log, storage/logs, the audit log or the stats cache: ' . json_encode($leaks));

$step('Open in Proxmox: the server and guest links');
$list = array_values(array_filter($http('GET', '/api/proxmox/servers')['json']['servers'] ?? [], static fn ($x) => (int) $x['id'] === $sid))[0] ?? [];
$ok(($list['panel_url'] ?? '') === "https://127.0.0.1:{$fakePort}/", 'the server row opens the node\'s web UI: ' . ($list['panel_url'] ?? 'none'));
$gl = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], 'link', 'vpsid');
$ok(($gl['100'] ?? '') === "https://127.0.0.1:{$fakePort}/#v1:0:=qemu%2F100:4:::::::" && ($gl['200'] ?? '') === "https://127.0.0.1:{$fakePort}/#v1:0:=lxc%2F200:4:::::::",
    'each guest row deep-links its page in the Proxmox UI (qemu and lxc): ' . json_encode([$gl['100'] ?? null, $gl['200'] ?? null]));
$r = $http('GET', '/api/proxmox/guests/' . $guestId('200') . '/detail');
$ok(($r['json']['guest']['link'] ?? '') === $gl['200'], 'the detail panel has the same link: ' . $r['status'] . ' ' . substr($r['body'], 0, 200));
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => 'auditor@pve!ro', 'secret' => '']));
$ok($r['status'] === 422, "changing the token ID without its secret is refused ({$r['status']})");
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => 'auditor@pve!ro', 'secret' => RO_SECRET]));
$ok($r['status'] === 200, "switch to a token without VM.PowerMgmt ({$r['status']} {$r['body']})");
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/power', ['action' => 'stop']);
$err = (string) ($r['json']['error'] ?? '');
$ok($r['status'] === 403 && ($r['json']['privilege'] ?? '') === 'VM.PowerMgmt' && str_contains($err, 'lacks the VM.PowerMgmt privilege on /vms/100')
    && str_contains($err, 'Datacenter -> Permissions -> Add -> API Token Permission') && str_contains($err, 'role ROXIPAM with VM.PowerMgmt') && str_contains($err, 'Required privileges'), "403 names VM.PowerMgmt and where to grant it: {$err}");
$ok($fakeStatus(100) === 'running', '100 is still running');
$r = $http('POST', '/api/proxmox/guests/' . $guestId('100') . '/console');
$ok(($r['json']['console'] ?? true) === false && str_contains((string) $r['json']['url'], '#v1:0:=qemu%2F100') && str_contains((string) ($r['json']['reason'] ?? ''), 'VM.Console'),
    'console without VM.Console: the guest page, with the reason: ' . $r['body']);
$r = $http('POST', "/api/proxmox/test/{$sid}");
$perm = array_column($r['json']['permissions'] ?? [], 'ok', 'privilege');
$ok(($r['json']['ok'] ?? false) === true && $perm === ['VM.Audit' => true, 'Sys.Audit' => true, 'Datastore.Audit' => false, 'VM.PowerMgmt' => false, 'VM.Console' => false, 'VM.Config.Options' => false]
    && count($r['json']['missing'] ?? []) === 4 && str_contains(implode(' ', $r['json']['missing']), 'ROXIPAM role'), 'Test lists what the read-only token holds and what it misses: ' . json_encode($perm));
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/notes', ['notes' => 'no config privilege']);
$ok($r['status'] === 403 && ($r['json']['privilege'] ?? '') === 'VM.Config.Options' && str_contains((string) ($r['json']['error'] ?? ''), 'notes and tags'),
    'a note write without VM.Config.Options is a 403 naming it: ' . ($r['json']['error'] ?? $r['body']));
$ok(in_array($q('SELECT notes FROM virtualizor_vps WHERE id = ?', [$guestId('100')])->fetchColumn(), [null, ''], true), 'and nothing was stored');
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form());
$ok($r['status'] === 200, 'back to the full token');
$r = $http('POST', "/api/proxmox/test/{$sid}");
$ok(($r['json']['missing'] ?? null) === [] && count(array_filter(array_column($r['json']['permissions'] ?? [], 'ok'))) === 6, 'the full token misses nothing');

// ---------------------------------------------------------------------------------------------
$step('Guest detail: live figures, history, cache, notes and tags');
$q('UPDATE virtualizor_vps SET stats_cache = NULL, stats_at = NULL');
$before = $reqs();
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail');
$d = $r['json']['stats'] ?? [];
$ok($r['status'] === 200 && ($d['source'] ?? '') === 'live' && ($d['calls'] ?? 0) === 3 && $reqs() === $before + 3, 'one read is three requests (status, rrddata, config): ' . ($reqs() - $before));
$ok(abs(($d['cpu']['percent'] ?? 0) - 3.1) < 0.01 && ($d['cpu']['cores'] ?? 0) === 4 && ($d['ram']['used'] ?? 0) == 1800 * 1048576 && ($d['ram']['total'] ?? 0) == 4 * 1073741824,
    'CPU 3.1 % of 4 cores, 1800 MiB of 4 GiB: ' . json_encode([$d['cpu'] ?? null, $d['ram'] ?? null]));
$ok(array_key_exists('used', $d['disk'] ?? []) && $d['disk']['used'] === null && ($d['disk']['total'] ?? 0) == 40 * 1073741824 && str_contains((string) ($d['unavailable']['disk_used'] ?? ''), 'reports 0 for QEMU'), 'a VM\'s disk use is unavailable, with why; the size is known');
$ok(($d['net']['in_total'] ?? 0) == 123456789 && ($d['net']['out_total'] ?? 0) == 98765432 && is_numeric($d['net']['in_rate'] ?? null) && ($d['uptime'] ?? 0) > 0 && ($d['state'] ?? '') === 'running',
    'network totals, the latest rate, uptime and state');
$ok(count($d['history']['points'] ?? []) === 70 && ($d['history']['columns'][1] ?? '') === 'cpu_percent', 'a 70-point history');
$ok(($d['tags'] ?? null) === ['web'] && ($d['notes'] ?? null) === '' && ($r['json']['controls']['notes']['editable'] ?? false) === true && ($r['json']['controls']['power']['allowed'] ?? false) === true, 'tags and notes from the config, all controls on');
$ok(!array_key_exists('digest', $d) && !str_contains($r['body'], SECRET), 'no config digest and no secret in the answer');
$before = $reqs();
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail');
$ok(($r['json']['stats']['cached'] ?? false) === true && $reqs() === $before, 'a second read within the cache time is served from the cache, nothing sent');
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail?timeframe=day');
$pts = $r['json']['stats']['history']['points'] ?? [];
$ok(($r['json']['stats']['timeframe'] ?? '') === 'day' && $reqs() === $before + 3 && count($pts) === 70 && ($pts[1][0] - $pts[0][0]) === 300, 'another timeframe is read again: 5-minute steps');
$r = $http('GET', '/api/proxmox/guests/' . $guestId('200') . '/detail?timeframe=bogus');
$ok(($r['json']['stats']['timeframe'] ?? '') === 'hour' && ($r['json']['stats']['disk']['used'] ?? 0) == 2 * 1073741824, 'an LXC reports its disk use; an unknown timeframe means hour');

$note = "Owner: ops <img src=x onerror=alert(1)>\nIt's the 'primary' web node.";
$before = $reqs('PUT ');
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/notes', ['notes' => $note]);
$cfg = array_column(json_decode((string) file_get_contents($state), true)['guests'], 'config', 'vmid')[100] ?? [];
$ok($r['status'] === 200 && ($cfg['description'] ?? null) === $note && $q('SELECT notes FROM virtualizor_vps WHERE id = ?', [$guestId('100')])->fetchColumn() === $note,
    'the note reaches Proxmox verbatim and is kept as the last description: ' . $r['body']);
$put = array_values(array_filter(explode("\n", (string) file_get_contents($reqLog)), static fn ($l) => str_starts_with($l, 'PUT ')));
$ok($reqs('PUT ') === $before + 1 && str_ends_with((string) end($put), '[description,digest]'), 'one PUT carrying only description and the digest: ' . end($put));
$audit = $q("SELECT * FROM audit_log WHERE action = 'proxmox.guest.notes' ORDER BY id DESC LIMIT 1")->fetch();
$det = json_decode((string) ($audit['details'] ?? ''), true) ?: [];
$ok($audit && $audit['username'] === 'pve-admin' && $audit['target'] === 'guest:100' && ($det['ok'] ?? null) === true && ($det['bytes'] ?? 0) === strlen($note), 'audited with user, guest, size and outcome');
$r = $http('GET', '/api/proxmox/guests/' . $guestId('100') . '/detail');
$ok(($r['json']['stats']['notes'] ?? null) === $note && ($r['json']['stats']['cached'] ?? true) === false, 'the write cleared the cache; the panel reads the new note');
$r = $http('GET', '/api/proxmox/guests');
$ok((array_column($r['json']['guests'] ?? [], 'has_notes', 'vpsid')['100'] ?? false) === true && !str_contains($r['body'], 'onerror=alert(1)'), 'the guest list flags the note without carrying it');
$before = $reqs();
foreach ([['notes' => str_repeat('a', 8193)], ['notes' => "bell\x07"], ['notes' => ['x']]] as $bad) {
    $r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/notes', $bad);
    $ok($r['status'] === 422, 'a bad note is refused (' . substr(json_encode($bad), 0, 40) . "): {$r['status']}");
}
foreach ([['tags' => ['bad tag!']], ['tags' => ['<img>']], ['tags' => array_map(static fn ($i) => "t{$i}", range(1, 17))], ['tags' => [str_repeat('t', 33)]], ['tags' => 5]] as $bad) {
    $r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/tags', $bad);
    $ok($r['status'] === 422, 'bad tags are refused (' . substr(json_encode($bad), 0, 40) . "): {$r['status']}");
}
$ok($reqs() === $before, 'none of them reached Proxmox');
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/tags', ['tags' => ['web', 'Prod', 'WEB', 'tier-1']]);
$fakeTags = array_column(json_decode((string) file_get_contents($state), true)['guests'], 'tags', 'vmid')[100] ?? null;
$ok($r['status'] === 200 && ($r['json']['tags'] ?? null) === ['web', 'Prod', 'tier-1'] && $fakeTags === 'web;Prod;tier-1'
    && $q('SELECT tags FROM virtualizor_vps WHERE id = ?', [$guestId('100')])->fetchColumn() === 'web,Prod,tier-1', 'tags deduplicated, written to Proxmox (;) and stored (,): ' . json_encode($fakeTags));
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/tags', ['tags' => []]);
$ok($r['status'] === 200 && (array_column(json_decode((string) file_get_contents($state), true)['guests'], 'tags', 'vmid')[100] ?? null) === null, 'an empty list deletes the tags');
$http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/tags', ['tags' => ['web']]);
$setState(static function (array &$s): void { $s['faults'] = ['PUT /nodes/pve1/qemu/100/config' => '500']; });
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('100') . '/notes', ['notes' => 'will fail']);
$ok($r['status'] === 502 && $q('SELECT notes FROM virtualizor_vps WHERE id = ?', [$guestId('100')])->fetchColumn() === $note, 'a failing write answers 502 and leaves the stored note alone');
$det = json_decode((string) $q("SELECT details FROM audit_log WHERE action = 'proxmox.guest.notes' ORDER BY id DESC LIMIT 1")->fetchColumn(), true);
$ok(($det['ok'] ?? null) === false && str_contains((string) ($det['error'] ?? ''), 'HTTP 500'), 'and is audited as failed');
$setState(static function (array &$s): void { $s['faults'] = []; });

// ---------------------------------------------------------------------------------------------
$step('Override the IPs of the guest discovery finds nothing for');
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('101') . '/ips', ['ips' => ['127.0.0.1']]);
$ok($r['status'] === 422, "a loopback override is refused ({$r['status']})");
$r = $http('PUT', '/api/proxmox/guests/' . $guestId('101') . '/ips', ['ips' => ['192.0.2.40']]);
$ok($r['status'] === 200, "override 101 = 192.0.2.40 ({$r['status']})");
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && ($links()['192.0.2.40'] ?? '') === "101@{$sid}", 'after a sync 192.0.2.40 is linked to 101: ' . json_encode($links()));
$ok($q('SELECT ip_source FROM virtualizor_vps WHERE server_id = ? AND vpsid = 102', [$sid])->fetchColumn() === 'cloud-init',
    '102 now runs with no agent answering: back to cloud-init, the sync still ok');

// ---------------------------------------------------------------------------------------------
$step('Failures: 500, timeout, cut-off and non-JSON fail the sync visibly and change nothing');
$rows = static fn () => md5(json_encode([
    $q('SELECT * FROM virtualizor_vps WHERE tenant_id = ? ORDER BY id', [$tid])->fetchAll(),
    $q('SELECT * FROM ip_addresses WHERE tenant_id = ? ORDER BY id', [$tid])->fetchAll(),
]));
foreach ([
    '500' => ['500', 'HTTP 500'],
    'timeout' => ['timeout:3', 'No answer from'],
    'cut-off answer' => ['truncate', 'cut off'],
    'non-JSON answer' => ['garbage', 'not Proxmox API JSON'],
] as $label => [$fault, $needle]) {
    $setState(static function (array &$s) use ($fault): void { $s['faults'] = ['GET /cluster/resources' => $fault]; });
    $before = $rows();
    file_put_contents($reqLog, '');
    $r = $http('POST', '/api/proxmox/sync');
    $srv = $r['json']['servers'][0] ?? [];
    $attempts = substr_count((string) file_get_contents($reqLog), '/cluster/resources');
    $ok($r['status'] === 502 && ($srv['status'] ?? '') === 'failed' && str_contains((string) $srv['error'], $needle), "{$label}: the sync fails with \"{$needle}\" ({$r['status']} " . ($srv['error'] ?? $r['body']) . ')');
    $ok($attempts === 2, "{$label}: retried once ({$attempts} attempts)");
    $ok($before === $rows(), "{$label}: no guest or IP row changed");
    $list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
    $ok(($list['last_sync_status'] ?? '') === 'failed' && str_contains((string) ($list['last_sync_error'] ?? ''), $needle) && $list['failing_since'] !== null, "{$label}: the server list shows the error and failing_since");
    $ok(($list['guest_count'] ?? null) === 5 && ($list['stored'] ?? []) === ['qemu' => 3, 'lxc' => 2, 'ipv4' => 5, 'ipv6' => 2], "{$label}: the server row still counts the 5 stored guests: " . json_encode([$list['guest_count'] ?? null, $list['stored'] ?? null]));
    if ($fault === 'timeout:3') {
        $ok($r['secs'] < 12, sprintf('the timed-out sync returned in %.1fs (2s timeout, one retry)', $r['secs']));
        sleep(4);
    }
}
$ok((int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox' AND title = 'Proxmox: pve-lab sync failing'", [$tid])->fetchColumn() >= 1, 'a "sync failing" notification was raised');
$r = $http('GET', '/api/dashboard');
$ok($r['status'] === 200, 'the rest of the app answers while Proxmox fails');

$step('A 500 on one guest mid-sync: incomplete, nothing removed or orphaned');
$setState(static function (array &$s): void {
    $s['faults'] = ['GET /nodes/pve2/lxc/200/config' => '500'];
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => $g['vmid'] !== 101));
});
$beforeLinks = $links();
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'partial' && str_contains((string) $srv['error'], 'guest 200') && str_contains((string) $srv['error'], 'HTTP 500'), 'the sync is incomplete and names guest 200: ' . ($srv['error'] ?? $r['body']));
$ok($links() === $beforeLinks, 'every link unchanged (101 vanished, but an incomplete sync reconciles nothing)');
$ok($q('SELECT removed_at FROM virtualizor_vps WHERE server_id = ? AND vpsid = 101', [$sid])->fetchColumn() === null, '101 is not marked removed');
$ok($q('SELECT ipv4 FROM virtualizor_vps WHERE server_id = ? AND vpsid = 200', [$sid])->fetchColumn() === '["192.0.2.30"]', "200's addresses are kept from the last read");
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok(($list['last_sync_status'] ?? '') === 'partial', 'the server list shows Incomplete');
$ok(($srv['guests'] ?? 0) === 4 && ($list['guest_count'] ?? null) === 5 && (int) $q('SELECT vps_count FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() === 5
    && ($list['stored']['qemu'] ?? null) === 3, 'the run saw 4 guests, but the server row and vps_count count the 5 stored ones, 101 included');

// ---------------------------------------------------------------------------------------------
$step('Resync: the vanished guest is removed and its IP flagged orphaned, then resolved');
$setState(static function (array &$s): void { $s['faults'] = []; });
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && $srv['vps_removed'] === 1 && $srv['orphaned'] === 1, 'ok, 1 guest removed, 1 IP orphaned: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'vps_removed', 'orphaned', 'error']))));
$ok(($links()['192.0.2.40'] ?? '') === "101@{$sid}!orphan", '192.0.2.40 is flagged orphaned, still pointing at 101');
$ok((int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox' AND title = 'Proxmox: pve-lab sync recovered'", [$tid])->fetchColumn() === 1, 'a "sync recovered" notification');
$r = $http('GET', '/api/proxmox/guests');
$orph = $r['json']['orphans'] ?? [];
$ok(count($orph) === 1 && $orph[0]['vmid'] === '101' && $orph[0]['ips'][0]['ip'] === '192.0.2.40' && $orph[0]['guest']['removed_at'] !== null, 'the orphan view lists 101 with 192.0.2.40');
$r = $http('GET', '/api/virtualizor/vps');
$ok(($r['json']['orphans'] ?? null) === [], 'the Virtualizor orphan view does not list it');
$orphanIp = (int) $orph[0]['ips'][0]['id'];
$r = $http('POST', "/api/virtualizor/orphans/{$orphanIp}", ['action' => 'free']);
$ok($r['status'] >= 400 && $q('SELECT virt_orphaned_at FROM ip_addresses WHERE id = ?', [$orphanIp])->fetchColumn() !== null, "the Virtualizor orphan action refuses a Proxmox orphan ({$r['status']})");
$r = $http('POST', "/api/proxmox/orphans/{$ipId}", ['action' => 'free']);
$ok($r['status'] === 409, "resolving an IP that is not orphaned is refused ({$r['status']})");
$r = $http('POST', "/api/proxmox/orphans/{$orphanIp}", ['action' => 'free']);
$ip40 = $q('SELECT status, vmid, virt_server_id, virt_orphaned_at FROM ip_addresses WHERE id = ?', [$orphanIp])->fetch();
$ok($r['status'] === 200 && $ip40['status'] === 'free' && $ip40['vmid'] === null && $ip40['virt_server_id'] === null && $ip40['virt_orphaned_at'] === null, 'resolved: freed and unlinked');
$ok(str_contains((string) $q("SELECT details FROM ip_history WHERE ip_id = ? ORDER BY id DESC LIMIT 1", [$orphanIp])->fetchColumn(), 'Proxmox: orphan reviewed, unlinked from guest 101'), 'the history says so');

// ---------------------------------------------------------------------------------------------
$step('Partial discovery: a DHCP address whose live read fails keeps its link');
$setState(static function (array &$s): void {
    foreach ($s['guests'] as &$g) {
        if ($g['vmid'] === 200) {
            $g['config']['net1'] = 'name=eth1,bridge=vmbr0,hwaddr=BC:24:11:00:02:01,ip=dhcp,type=veth';
            $g['lxc_interfaces'] = [['name' => 'lo', 'inet' => '127.0.0.1/8'], ['name' => 'eth0', 'inet' => '192.0.2.30/24'], ['name' => 'eth1', 'inet' => '192.0.2.31/24']];
        }
    }
});
$r = $http('POST', '/api/proxmox/sync');
$ok(($links()['192.0.2.31'] ?? '') === "200@{$sid}", 'the DHCP address read from the live interfaces is linked: ' . json_encode($links()));
$setState(static function (array &$s): void { $s['faults'] = ['GET /nodes/pve2/lxc/200/interfaces' => '500']; });
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($links()['192.0.2.31'] ?? '') === "200@{$sid}" && ($links()['192.0.2.30'] ?? '') === "200@{$sid}" && ($srv['kept'] ?? 0) >= 1 && ($srv['orphaned'] ?? -1) === 0,
    'only the static address was read: the DHCP link is kept, not orphaned: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'kept', 'orphaned', 'warnings']))));
$setState(static function (array &$s): void { $s['faults'] = []; });

// ---------------------------------------------------------------------------------------------
$step('An IP linked to a Virtualizor VPS is not taken over');
$q("INSERT INTO virtualizor_servers (tenant_id, source, name, host) VALUES (?, 'ui', 'virt-1', 'virt1.example.test')", [$tid]);
$virt = (int) $pdo->lastInsertId();
$q("UPDATE ip_addresses SET vmid = '777', vname = 'v777', vserver = 'virt-1', virt_server_id = ? WHERE ip = '192.0.2.30'", [$virt]);
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($links()['192.0.2.30'] ?? '') === "777@{$virt}" && $srv['conflicts'] >= 1, '192.0.2.30 stays on the Virtualizor VPS, counted as a conflict');
$q("UPDATE ip_addresses SET vmid = NULL, vname = NULL, vserver = NULL, virt_server_id = NULL WHERE ip = '192.0.2.30'");
$q('DELETE FROM virtualizor_servers WHERE id = ?', [$virt]);

// ---------------------------------------------------------------------------------------------
$step('Permission gaps: named, never mistaken for an empty cluster, nothing reconciled');
$setState(static function (array &$s): void {
    $s['tokens']['narrow@pve!agent'] = ['secret' => NARROW_SECRET, 'privs' => ['VM.GuestAgent.Audit']];
    $s['tokens']['noagent@pve!audit'] = ['secret' => NOAGENT_SECRET, 'privs' => ['VM.Audit', 'Sys.Audit']];
    $s['tokens']['nosys@pve!audit'] = ['secret' => NOSYS_SECRET, 'privs' => ['VM.Audit', 'VM.GuestAgent.Audit']];
    $s['tokens']['scoped@pve!pool'] = ['secret' => SCOPED_SECRET, 'privs' => [], 'acl' => ['/pool/empty-pool' => ['VM.Audit' => 1, 'Pool.Audit' => 1], '/nodes' => ['Sys.Audit' => 1]]];
    $s['tokens']['nonprop@pve!vms'] = ['secret' => NONPROP_SECRET, 'privs' => [], 'acl' => ['/vms' => ['VM.Audit' => 0], '/' => ['Sys.Audit' => 1]]];
});
$useToken = static function (string $token, string $secret) use ($http, $form, $sid): int {
    return $http('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => $token, 'secret' => $secret]))['status'];
};
$vpsCount = static fn () => (int) $q('SELECT vps_count FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
$active = static fn () => array_map('intval', array_column($q('SELECT vpsid FROM virtualizor_vps WHERE server_id = ? AND removed_at IS NULL ORDER BY CAST(vpsid AS UNSIGNED)', [$sid])->fetchAll(), 'vpsid'));
$r = $http('POST', '/api/proxmox/sync');
$baseLinks = $links();
$baseList = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok($active() === [100, 102, 200, 201] && $vpsCount() === 4 && ($baseList['guest_count'] ?? null) === 4, '4 stored guests to start from: ' . json_encode($active()));

$ok($useToken('noagent@pve!audit', NOAGENT_SECRET) === 200, 'token with VM.Audit and Sys.Audit, no VM.GuestAgent.Audit');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$agentWarn = implode(' | ', array_filter($srv['warnings'] ?? [], static fn ($w) => str_starts_with($w, 'guest agent:')));
$ok(($srv['status'] ?? '') === 'ok' && $srv['guests'] === 4 && $srv['problem'] === null && $srv['orphaned'] === 0 && $srv['vps_removed'] === 0,
    'no guest-agent privilege: ok, 4 guests, nothing orphaned: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'guests', 'error', 'orphaned']))));
$ok(str_contains($agentWarn, 'lacks the VM.GuestAgent.Audit privilege on /vms/100 (HTTP 403)') && str_contains($agentWarn, "pveum acl modify /vms --tokens 'noagent@pve!audit'"),
    "the guest-agent 403 is a warning naming the privilege and the fix: {$agentWarn}");
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok($links() === $baseLinks && $vpsCount() === 4 && $list['guest_count'] === 4 && $list['linked_ips'] === $baseList['linked_ips'], 'links unchanged, counters 4');

$ok($useToken('narrow@pve!agent', NARROW_SECRET) === 200, 'token with only VM.GuestAgent.Audit (no VM.Audit): the live case');
$before = $rows();
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$fix = (string) ($srv['problem']['fix'] ?? '');
$ok($r['status'] === 502 && ($srv['status'] ?? '') === 'failed' && $srv['guests'] === 0 && ($srv['problem']['kind'] ?? '') === 'permission' && ($srv['problem']['privilege'] ?? '') === 'VM.Audit'
    && str_contains((string) $srv['error'], 'lacks VM.Audit on /vms') && str_contains((string) $srv['error'], 'not an empty cluster') && str_contains((string) $srv['error'], 'Nothing was reconciled'),
    'an empty list without VM.Audit is a permission failure, not an empty cluster: ' . ($srv['error'] ?? $r['body']));
$ok(str_contains((string) ($r['json']['message'] ?? ''), 'pve-lab: no permission (VM.Audit missing)'), 'the sync answer says so: ' . ($r['json']['message'] ?? ''));
$ok(str_contains($fix, "pveum acl modify /vms --tokens 'narrow@pve!agent' --roles PVEAuditor") && str_contains($fix, "pveum acl modify /vms --users 'narrow@pve' --roles PVEAuditor")
    && str_contains($fix, 'Datacenter -> Permissions -> Add -> API Token Permission'), "the fix names the pveum commands and the UI path: {$fix}");
$ok($before === $rows() && $links() === $baseLinks && $active() === [100, 102, 200, 201], 'no guest or IP row touched, nothing removed or orphaned');
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok($vpsCount() === 4 && $list['guest_count'] === 4 && $list['stored']['qemu'] === 2 && $list['stored']['lxc'] === 2 && $list['linked_ips'] === $baseList['linked_ips'],
    'vps_count, GUESTS, VMs/CTs and linked IPs still count the stored rows: ' . json_encode([$vpsCount(), $list['guest_count'], $list['stored'], $list['linked_ips']]));
$ok($list['last_sync_status'] === 'failed' && ($list['last_sync_summary']['problem']['kind'] ?? '') === 'permission' && str_contains((string) $list['last_sync_error'], 'VM.Audit')
    && strlen((string) $list['last_sync_error']) <= 255, 'the server row is marked a permission failure, with the privilege in the stored error');
$ok((int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox' AND title = 'Proxmox: pve-lab sync not permitted' AND message LIKE '%pveum acl modify /vms%'", [$tid])->fetchColumn() === 1,
    'a "sync not permitted" notification carries the fix');
$r = $http('POST', "/api/proxmox/test/{$sid}");
$ok(($r['json']['ok'] ?? false) === true && ($r['json']['guests'] ?? -1) === 0 && str_contains((string) ($r['json']['warning'] ?? ''), 'lacks VM.Audit on /vms'),
    'Test says why it sees 0 guests: ' . ($r['json']['warning'] ?? $r['body']));

$setState(static function (array &$s): void { $s['faults'] = ['GET /access/permissions' => '500']; });
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'partial' && str_contains((string) $srv['error'], 'permissions could not be checked') && str_contains((string) $srv['error'], 'the 4 stored guest(s) are kept'),
    'empty list, permission check failing, guests stored: incomplete, nothing reconciled: ' . ($srv['error'] ?? $r['body']));
$ok($before === $rows() && $links() === $baseLinks && $vpsCount() === 4, 'still no row touched, vps_count 4');
$setState(static function (array &$s): void { $s['faults'] = []; });

$ok($useToken('nosys@pve!audit', NOSYS_SECRET) === 200, 'token with VM.Audit and VM.GuestAgent.Audit, no Sys.Audit');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$nodeWarn = implode(' | ', array_filter($srv['warnings'] ?? [], static fn ($w) => str_starts_with($w, 'node figures:')));
$ok(($srv['status'] ?? '') === 'ok' && $srv['guests'] === 4 && count($srv['nodes']) === 2 && $srv['nodes'][0]['cpu'] === null && $srv['nodes'][0]['mem_mb'] === null
    && str_contains($nodeWarn, 'lacks Sys.Audit on /nodes') && str_contains($nodeWarn, "pveum acl modify /nodes --tokens 'nosys@pve!audit' --roles PVEAuditor"),
    "no Sys.Audit: guests read, nodes listed without figures, a warning naming Sys.Audit: {$nodeWarn}");
$ok($vpsCount() === 4 && $links() === $baseLinks, 'counters 4, links unchanged');

$ok($useToken('scoped@pve!pool', SCOPED_SECRET) === 200, 'a token scoped to a pool whose guests are all gone (VM.Audit on /pool/empty-pool only)');
$failsBefore = (int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox' AND title = 'Proxmox: pve-lab sync not permitted'", [$tid])->fetchColumn();
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && $srv['problem'] === null && $srv['empty'] === 'confirmed' && str_contains((string) $srv['guard'], 'it holds VM.Audit')
    && $srv['vps_removed'] === 0 && $srv['orphaned'] === 0, 'a scoped token seeing an empty pool is not a permission failure: ok, the guard keeps everything: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'error', 'guard']))));
$ok($links() === $baseLinks && $active() === [100, 102, 200, 201] && $vpsCount() === 4
    && $q('SELECT failing_since FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() === null, 'nothing removed or orphaned, counters 4, not marked failing (no backoff)');

$ok($useToken('nonprop@pve!vms', NONPROP_SECRET) === 200, 'a token with VM.Audit on /vms that does not propagate');
$before = $rows();
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'failed' && ($srv['problem']['privilege'] ?? '') === 'VM.Audit' && str_contains((string) $srv['error'], 'lacks VM.Audit on /vms'),
    'a non-propagating /vms grant reaches no guest: a permission failure: ' . ($srv['error'] ?? $r['body']));
$ok($before === $rows() && $vpsCount() === 4 && (int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox' AND title = 'Proxmox: pve-lab sync not permitted'", [$tid])->fetchColumn() === $failsBefore + 1,
    'no row touched, counters 4, a "not permitted" notification');

$ok($useToken('roxipam@pve!sync', SECRET) === 200, 'back to the full token');
$liveGuests = json_decode((string) file_get_contents($state), true)['guests'];
$setState(static function (array &$s): void { $s['guests'] = []; });
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && $srv['problem'] === null && $srv['empty'] === 'confirmed' && $srv['vps_removed'] === 0 && $srv['orphaned'] === 0 && $srv['freed'] === 0
    && str_contains((string) $srv['guard'], 'it holds VM.Audit') && str_contains((string) $srv['guard'], 'Nothing was reconciled: 4 stored guest(s)'),
    'VM.Audit held and the list empty while guests are stored: the guard says so and why, nothing reconciled: ' . ($srv['guard'] ?? $r['body']));
$ok($links() === $baseLinks && $active() === [100, 102, 200, 201] && $vpsCount() === 4, 'no guest removed, no link orphaned, vps_count 4');
$setState(static function (array &$s) use ($liveGuests): void { $s['guests'] = array_values(array_filter($liveGuests, static fn ($g) => !empty($g['template']))); });
file_put_contents($reqLog, '');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['status'] ?? '') === 'ok' && $srv['templates'] === 1 && $srv['problem'] === null && str_contains((string) $srv['guard'], 'Nothing was reconciled: 4 stored guest(s)')
    && !str_contains((string) file_get_contents($reqLog), '/access/permissions') && $active() === [100, 102, 200, 201],
    'only a template left: the token evidently sees guests, no permission check, the guard keeps everything');
$setState(static function (array &$s) use ($liveGuests): void { $s['guests'] = $liveGuests; });
$r = $http('POST', '/api/proxmox/sync');
$ok(($r['json']['servers'][0]['status'] ?? '') === 'ok' && $r['json']['servers'][0]['guests'] === 4 && $links() === $baseLinks, 'the guests come back: ok, 4 guests, links as before');

// ---------------------------------------------------------------------------------------------
$step('The worker schedules the sync with the shared interval');
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '5') ON DUPLICATE KEY UPDATE value = '5'", [$tid]);
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` = 'proxmox_sync_started_at'", [$tid]);
$before = (string) $q('SELECT last_sync_at FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn();
sleep(1);
[$code, $out] = $sh('bin/worker.php --once');
$ok(str_contains($out, "Proxmox sync for tenant {$tid}") && str_contains($out, 'pve-lab=ok(4 guests)'), 'worker --once ran the Proxmox sync: ' . trim(implode(' | ', array_filter(explode("\n", $out), static fn ($l) => str_contains($l, 'Proxmox')))));
$ok((string) $q('SELECT last_sync_at FROM virtualizor_servers WHERE id = ?', [$sid])->fetchColumn() !== $before, 'last_sync_at moved');
[$code, $out] = $sh('bin/worker.php --once');
$ok(!str_contains($out, 'Proxmox sync for tenant'), 'a second tick inside the interval does not sync again');
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '0') ON DUPLICATE KEY UPDATE value = '0'", [$tid]);

// ---------------------------------------------------------------------------------------------
$step('A token nobody granted anything: Test and the sync say what is missing');
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => 'bare@pve!none', 'secret' => 'cccccccc-dddd-4eee-8fff-000000000000']));
$ok($r['status'] === 200, 'switched to a token without privileges');
$r = $http('POST', "/api/proxmox/test/{$sid}");
$ok(($r['json']['guests'] ?? -1) === 0 && str_contains((string) ($r['json']['warning'] ?? ''), 'lacks VM.Audit on /vms') && count($r['json']['missing'] ?? []) === 6,
    'Test: 0 guests, explained by the missing VM.Audit, and all six privileges listed as missing: ' . ($r['json']['warning'] ?? $r['body']));
$stored = (int) $q('SELECT COUNT(*) FROM virtualizor_vps WHERE server_id = ? AND removed_at IS NULL', [$sid])->fetchColumn();
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($srv['problem']['privilege'] ?? '') === 'VM.Audit' && str_contains((string) ($srv['error'] ?? ''), 'VM.Audit')
    && (int) $q('SELECT COUNT(*) FROM virtualizor_vps WHERE server_id = ? AND removed_at IS NULL', [$sid])->fetchColumn() === $stored,
    "the sync names the missing VM.Audit and keeps the {$stored} stored guests: " . ($srv['error'] ?? $r['body']));

$step('Ignored address ranges: docker bridges and link-local noise dropped at discovery');
$r = $http('PUT', "/api/proxmox/servers/{$sid}", $form(['token_id' => 'roxipam@pve!sync', 'secret' => SECRET]));
$ok($r['status'] === 200, 'the full token is back before the filtered sync');
$http('POST', '/api/proxmox/sync');
$notesBefore = (int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox'", [$tid])->fetchColumn();
$setState(static function (array &$s): void {
    $s['guests'][] = ['vmid' => 103, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'docker-host', 'status' => 'running', 'maxcpu' => 4, 'cpu' => 0.02,
        'maxmem' => 4294967296, 'mem' => 1073741824, 'maxdisk' => 42949672960, 'disk' => 0, 'tags' => 'docker',
        'config' => ['name' => 'docker-host', 'ostype' => 'l26', 'agent' => '1', 'net0' => 'virtio=BC:24:11:00:01:03,bridge=vmbr0'],
        'agent' => [
            ['name' => 'eth0', 'ip-addresses' => [
                ['ip-address' => '192.0.2.60', 'ip-address-type' => 'ipv4', 'prefix' => 24],
                ['ip-address' => 'fe80::be24:11ff:fe00:103', 'ip-address-type' => 'ipv6', 'prefix' => 64],
            ]],
            ['name' => 'docker0', 'ip-addresses' => [['ip-address' => '172.17.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 16]]],
            ['name' => 'br-2a1b', 'ip-addresses' => [['ip-address' => '172.18.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 16]]],
            ['name' => 'br-3c2d', 'ip-addresses' => [['ip-address' => '172.19.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 16]]],
            ['name' => 'br-4e3f', 'ip-addresses' => [['ip-address' => '172.20.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 16]]],
            ['name' => 'br-5a4b', 'ip-addresses' => [['ip-address' => '172.21.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 16]]],
            ['name' => 'br-6b5c', 'ip-addresses' => [['ip-address' => 'fdba::1', 'ip-address-type' => 'ipv6', 'prefix' => 64]]],
            ['name' => 'veth7c6d', 'ip-addresses' => [['ip-address' => 'fe80::7c6d', 'ip-address-type' => 'ipv6', 'prefix' => 64]]],
        ]];
    $s['guests'][] = ['vmid' => 104, 'type' => 'qemu', 'node' => 'pve2', 'name' => 'only-private', 'status' => 'running', 'maxcpu' => 2, 'cpu' => 0.01,
        'maxmem' => 2147483648, 'mem' => 536870912, 'maxdisk' => 21474836480, 'disk' => 0,
        'config' => ['name' => 'only-private', 'ostype' => 'l26', 'agent' => '1', 'net0' => 'virtio=BC:24:11:00:01:04,bridge=vmbr0'],
        'agent' => [['name' => 'eth0', 'ip-addresses' => [
            ['ip-address' => '10.1.2.3', 'ip-address-type' => 'ipv4', 'prefix' => 24],
            ['ip-address' => 'fe80::1', 'ip-address-type' => 'ipv6', 'prefix' => 64],
        ]]]];
});
$r = $http('GET', '/api/settings/ignored-ranges');
$ir = $r['json'] ?? [];
$ok($r['status'] === 200 && ($ir['default'] ?? false) === true && count($ir['classes'] ?? []) === 5 && ($ir['custom'] ?? null) === [],
    'the setting starts on the built-in defaults: ' . substr($r['body'], 0, 200));
$ok(array_column($ir['classes'] ?? [], 'key') === ['private_ipv4', 'loopback', 'link_local', 'cgnat', 'unique_local']
    && ($ir['classes'][0]['ranges'] ?? []) === ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'] && ($ir['classes'][0]['enabled'] ?? false) === true,
    'five classes, all on, each with its ranges: ' . json_encode($ir['classes'][0] ?? null));
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$g103 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '103'", [$sid])->fetch();
$g104 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '104'", [$sid])->fetch();
$ok(($srv['status'] ?? '') === 'ok' && $g103 !== false, 'the sync reads the two new guests: ' . ($srv['error'] ?? $r['body']));
$ok($g103['ipv4'] === '["192.0.2.60"]' && $g103['ipv6'] === '[]' && $g103['ip_source'] === 'agent',
    'docker bridges and link-local dropped as the agent reports them: one address kept (' . $g103['ipv4'] . ' ' . $g103['ipv6'] . ' ' . $g103['ip_source'] . ')');
$ok(count(json_decode((string) $g103['ipv4'], true)) + count(json_decode((string) $g103['ipv6'], true)) === 1, 'nine reported, eight dropped, one shown');
$ignoredIps = ['172.17.0.1', '172.18.0.1', '172.19.0.1', '172.20.0.1', '172.21.0.1', 'fe80::be24:11ff:fe00:103', 'fdba::1', 'fe80::7c6d'];
$ph = implode(',', array_fill(0, count($ignoredIps), '?'));
$ok((int) $q("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = ? AND ip IN ({$ph})", [$tid, ...$ignoredIps])->fetchColumn() === 0,
    'no row and no link for any dropped address');
$ok(($links()['192.0.2.60'] ?? '') === "103@{$sid}", 'the one surviving address is linked: ' . json_encode($links()));
$ok($g104['ipv4'] === '[]' && $g104['ipv6'] === '[]' && $g104['ip_source'] === 'ignored',
    'a guest whose only addresses are private reads as ignored, not as no source: ' . $g104['ip_source']);
$ok(($srv['skipped'] ?? -1) === 1 && ($srv['unowned'][0]['ip'] ?? '') === '198.51.100.50',
    'nothing dropped is counted "not in IPAM": only 198.51.100.50 is unowned: ' . json_encode(array_intersect_key($srv, array_flip(['skipped', 'unowned']))));
$ok(($srv['warnings'] ?? null) === [], 'no warning per dropped address: ' . json_encode($srv['warnings'] ?? null));
$ok(($srv['ip_sources']['agent'] ?? 0) >= 1 && ($srv['ip_sources']['ignored'] ?? 0) === 1, 'the sync summary counts the new source: ' . json_encode($srv['ip_sources'] ?? null));
$ok((int) $q("SELECT COUNT(*) FROM notifications WHERE tenant_id = ? AND type = 'proxmox'", [$tid])->fetchColumn() === $notesBefore, 'no notification was raised by the filtering');
$gr = $http('GET', '/api/proxmox/guests');
$byId = array_column($gr['json']['guests'] ?? [], null, 'vpsid');
$ok(count($byId['103']['addresses'] ?? []) === 1 && ($byId['103']['addresses'][0]['state'] ?? '') === 'linked' && ($byId['103']['unowned'] ?? -1) === 0,
    'the guest list shows the one address and counts no "not in IPAM" for the noise: ' . json_encode($byId['103'] ?? null));
$ok(($byId['104']['ip_source'] ?? '') === 'ignored' && ($byId['104']['addresses'] ?? null) === [] && ($byId['104']['unowned'] ?? -1) === 0,
    'the all-ignored guest is flagged for the explicit line, with nothing unowned: ' . json_encode($byId['104'] ?? null));
$list = $http('GET', '/api/proxmox/servers')['json']['servers'][0] ?? [];
$ok((int) ($list['last_sync_summary']['skipped'] ?? -1) === 1, 'the server row "not in IPAM" counter counts survivors only');

// ---------------------------------------------------------------------------------------------
$step('The setting through the API: round trip, reset, and hostile values refused without a 5xx');
$allOn = [];
foreach ($ir['classes'] as $c) {
    $allOn[$c['key']] = true;
}
$put = static function (array $body) use ($http): array {
    return $http('PUT', '/api/settings/ignored-ranges', $body);
};
$r = $put(['classes' => array_merge($allOn, ['cgnat' => false]), 'custom' => "  203.0.113.0/24 \n\n# docker\n"]);
$ok($r['status'] === 200 && ($r['json']['default'] ?? true) === false && ($r['json']['custom'] ?? []) === ['203.0.113.0/24'],
    'save: a class off and one custom CIDR round-trip: ' . substr($r['body'], 0, 200));
$r = $http('GET', '/api/settings/ignored-ranges');
$ok(($r['json']['default'] ?? true) === false && ($r['json']['classes'][3]['enabled'] ?? true) === false && ($r['json']['custom'] ?? []) === ['203.0.113.0/24'],
    'read back: carrier-grade NAT off, the custom range kept, not the default any more');
$storedRow = (string) $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ignored_ranges'", [$tid])->fetchColumn();
$ok(str_contains($storedRow, '203.0.113.0/24') && str_contains($storedRow, '"cgnat":false'), 'stored as one tenant override: ' . $storedRow);
$hostile = [
    'markup' => ['custom' => '<img src=x onerror=alert(1)>'],
    'sql fragment' => ['custom' => "1'; DROP TABLE ip_addresses; --"],
    '4 KB string' => ['custom' => str_repeat('a', 4096)],
    'a good line then a bad one' => ['custom' => "198.51.100.0/24\nnot-a-cidr"],
    'an address with no prefix' => ['custom' => '198.51.100.7'],
    'an unknown class' => ['classes' => ['docker' => true]],
];
foreach ($hostile as $label => $override) {
    $r = $put(array_merge(['classes' => $allOn, 'custom' => ''], $override));
    $ok($r['status'] === 422 && str_contains($r['body'], 'error'), "{$label} is refused with 422, not a 5xx ({$r['status']}): " . substr($r['body'], 0, 140));
}
$ok(str_contains((string) $put(['classes' => $allOn, 'custom' => "198.51.100.0/24\nnope"])['json']['error'] ?? '', 'line 2'),
    'the refusal names the offending line');
$ok((string) $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ignored_ranges'", [$tid])->fetchColumn() === $storedRow,
    'a refused save changes nothing');
$ok((int) $q('SELECT COUNT(*) FROM ip_addresses')->fetchColumn() > 0, 'the SQL fragment did not touch a table');
$ok(!str_contains((string) $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ignored_ranges'", [$tid])->fetchColumn(), '<img'), 'no markup is ever stored');
$r = $http('DELETE', '/api/settings/ignored-ranges');
$ok($r['status'] === 200 && ($r['json']['default'] ?? false) === true && count(array_filter(array_column($r['json']['classes'] ?? [], 'enabled', 'key'))) === 5 && ($r['json']['custom'] ?? null) === [],
    'reset: every class back on, the box empty, the override gone: ' . substr($r['body'], 0, 200));
$ok($q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ignored_ranges'", [$tid])->fetchColumn() === false,
    'the tenant override row is removed, not left as a copy of the defaults');

// ---------------------------------------------------------------------------------------------
$step('Empty box with every class off: everything comes back, then each switch does its own job');
$allOff = array_map(static fn () => false, $allOn);
$r = $put(['classes' => $allOff, 'custom' => '']);
$ok($r['status'] === 200 && count(array_filter(array_column($r['json']['classes'] ?? [], 'enabled', 'key'))) === 0, 'every class off, an empty box');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$g103 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '103'", [$sid])->fetch();
$v4 = json_decode((string) $g103['ipv4'], true);
$v6 = json_decode((string) $g103['ipv6'], true);
$ok(count($v4) === 6 && count($v6) === 3 && $g103['ip_source'] === 'agent', 'everything shows again: six IPv4 and three IPv6: ' . $g103['ipv4'] . ' ' . $g103['ipv6']);
$ok(in_array('172.17.0.1', $v4, true) && in_array('fdba::1', $v6, true), 'the docker bridge and the unique-local address are back');
$ok(($srv['skipped'] ?? -1) === 7, 'the unowned counter counts them again (7: five bridges, 10.1.2.3, 198.51.100.50): ' . ($srv['skipped'] ?? 'null'));
$gr = $http('GET', '/api/proxmox/guests');
$byId = array_column($gr['json']['guests'] ?? [], null, 'vpsid');
$ok(($byId['103']['unowned'] ?? -1) === 5 && ($byId['104']['ip_source'] ?? '') === 'agent', 'the guest list counts five unowned on 103 and shows 104 again');
$ok((int) $q("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = ? AND ip IN ('172.17.0.1', 'fdba::1')", [$tid])->fetchColumn() === 0, 'still no row or link for an address no subnet owns');

$r = $put(['classes' => array_merge($allOn, ['private_ipv4' => false]), 'custom' => '']);
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$g103 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '103'", [$sid])->fetch();
$v4 = json_decode((string) $g103['ipv4'], true);
$v6 = json_decode((string) $g103['ipv6'], true);
$ok(count($v4) === 6 && $v6 === [] && in_array('172.21.0.1', $v4, true), 'private IPv4 off only: the five bridges are back, the three IPv6 link-local addresses stay dropped: ' . $g103['ipv4'] . ' ' . $g103['ipv6']);

$r = $put(['classes' => $allOn, 'custom' => '198.51.100.0/24']);
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$g201 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '201'", [$sid])->fetch();
$ok($g201['ip_source'] === 'ignored' && ($srv['skipped'] ?? -1) === 0,
    'a custom range covers the container address: 198.51.100.50 is dropped, nothing is "not in IPAM": ' . $g201['ip_source'] . ' / ' . ($srv['skipped'] ?? 'null'));

$r = $http('DELETE', '/api/settings/ignored-ranges');
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$g103 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '103'", [$sid])->fetch();
$g104 = $q("SELECT * FROM virtualizor_vps WHERE server_id = ? AND vpsid = '104'", [$sid])->fetch();
$ok($g103['ipv4'] === '["192.0.2.60"]' && $g103['ipv6'] === '[]' && $g104['ip_source'] === 'ignored' && ($srv['skipped'] ?? -1) === 1,
    'reset to the defaults filters again: one address on 103, 104 ignored, one unowned: ' . $g103['ipv4'] . ' ' . $g104['ip_source'] . ' / ' . ($srv['skipped'] ?? 'null'));

// ---------------------------------------------------------------------------------------------
$step('Address cache: a guest keeps its last known set, a real read replaces it, an override wins');
$guestId = static fn (string $vmid) => (int) $q('SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$sid, $vmid])->fetchColumn();
$row100 = static fn () => $q("SELECT ipv4, ipv6, ip_source, ip_read_at FROM virtualizor_vps WHERE server_id = ? AND vpsid = '100'", [$sid])->fetch();
$link100 = static fn (string $ip) => $links()[$ip] ?? '';
$setAgent100 = static function (?array $interfaces) use ($setState): void {
    $setState(static function (array &$s) use ($interfaces): void {
        foreach ($s['guests'] as &$g) {
            if ((int) $g['vmid'] === 100) {
                $g['config']['agent'] = '1';
                if ($interfaces === null) {
                    unset($g['agent'], $g['config']['agent']);
                } else {
                    $g['agent'] = $interfaces;
                }
            }
        }
    });
};
$eth = static fn (string $ip) => [['name' => 'eth0', 'ip-addresses' => [['ip-address' => $ip, 'ip-address-type' => 'ipv4', 'prefix' => 24]]]];
$r = $http('POST', '/api/proxmox/sync');
$base = $row100();
$ok($base['ipv4'] === '["192.0.2.10"]' && $base['ip_source'] === 'agent' && $base['ip_read_at'] !== null,
    'the fixture read is stored with its source and the time it was read: ' . json_encode($base));

// 1. The agent is gone: nothing was read, so the cached set and its timestamp stay exactly as they were.
$setAgent100(null);
$r = $http('POST', '/api/proxmox/sync');
$after = $row100();
$ok($after['ipv4'] === $base['ipv4'] && $after['ipv6'] === $base['ipv6'] && $after['ip_read_at'] === $base['ip_read_at'],
    'agent absent: the last known set and its read time are kept, not cleared: ' . json_encode($after));
$ok($link100('192.0.2.10') === "100@{$sid}", 'agent absent: the link is kept');
$guestRow = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($guestRow['100']['ip_read_at'] ?? null) === $base['ip_read_at'] && ($guestRow['100']['ip_stale'] ?? true) === false,
    'the guest list serves the cached set with its age: ' . json_encode($guestRow['100'] ?? null));

$complete100 = static fn (): int => (int) $q("SELECT ip_complete FROM virtualizor_vps WHERE server_id = ? AND vpsid = '100'", [$sid])->fetchColumn();
$ok($complete100() === 0, 'agent absent on a running guest: the cached set may be out of date, so it no longer counts as complete');

// 2. A working agent answers with an explicit empty list: that is a real empty set, not a failed read.
sleep(1);
$setAgent100([]);
$r = $http('POST', '/api/proxmox/sync');
$after = $row100();
$ok($after['ipv4'] === '[]' && $after['ipv6'] === '[]' && $after['ip_source'] === 'agent' && $after['ip_read_at'] !== $base['ip_read_at'],
    'an explicit empty agent answer replaces the set and moves the read time: ' . json_encode($after));
$ok($link100('192.0.2.10') === "100@{$sid}!orphan", 'and the address it no longer reports is orphaned in that same run: ' . json_encode($links()));

// 3. A new set replaces it at once, and an address no longer reported disappears in that run.
$setAgent100($eth('192.0.2.77'));
$r = $http('POST', '/api/proxmox/sync');
$after = $row100();
$ok($after['ipv4'] === '["192.0.2.77"]' && $after['ip_source'] === 'agent', 'a new set replaces the previous one at once: ' . json_encode($after));
$ok($link100('192.0.2.77') === "100@{$sid}", 'the new address is linked');
$ok($complete100() === 1, 'and the set is complete again');
$power100 = static fn (string $status) => $setState(static function (array &$s) use ($status): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 100) {
            $g['status'] = $status;
        }
    }
});
$power100('stopped');
$http('POST', '/api/proxmox/sync');
$ok($complete100() === 1 && $row100()['ipv4'] === '["192.0.2.77"]', 'stopping the guest keeps the set the agent last gave, still complete');
$power100('running');
$http('POST', '/api/proxmox/sync');

// 4. An operator override always wins and survives a refresh.
$r = $http('PUT', "/api/proxmox/guests/{$guestId('100')}/ips", ['ips' => ['192.0.2.99']]);
$ok($r['status'] === 200, 'the override is saved');
$http('POST', '/api/proxmox/sync');
$after = $row100();
$ok($after['ipv4'] === '["192.0.2.99"]' && $after['ip_source'] === 'override', 'the override wins over what the agent reports: ' . json_encode($after));
$http('POST', '/api/proxmox/sync');
$ok($row100()['ipv4'] === '["192.0.2.99"]', 'a second sync does not drop it');
$http('PUT', "/api/proxmox/guests/{$guestId('100')}/ips", ['ips' => null]);
$http('POST', '/api/proxmox/sync');
$ok($row100()['ipv4'] === '["192.0.2.77"]' && $row100()['ip_source'] === 'agent', 'clearing the override returns to discovery');

// 4b. An override is what the operator typed, so the ignored ranges never hide it — even in private
// space, where discovery would drop the same address.
$r = $http('PUT', "/api/proxmox/guests/{$guestId('104')}/ips", ['ips' => ['10.0.0.5']]);
$ok($r['status'] === 200, "a private override is accepted ({$r['status']}): " . substr($r['body'], 0, 200));
$http('POST', '/api/proxmox/sync');
$g = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($g['104']['addresses'][0]['ip'] ?? null) === '10.0.0.5' && ($g['104']['ip_source'] ?? '') === 'override',
    'the serve-time filter leaves an operator override alone: ' . json_encode($g['104'] ?? null));
$detail = $http('GET', "/api/proxmox/guests/{$guestId('104')}/detail");
$ok(str_contains($detail['body'], '10.0.0.5'), 'and the guest panel shows it: ' . substr($detail['body'], 0, 300));
$http('PUT', "/api/proxmox/guests/{$guestId('104')}/ips", ['ips' => null]);
$http('POST', '/api/proxmox/sync');

// 4b2. An active override is always current: its age never makes it stale, because a set the operator
// typed was not read at all.
$http('PUT', "/api/proxmox/guests/{$guestId('103')}/ips", ['ips' => ['192.0.2.61']]);
$http('POST', '/api/proxmox/sync');
$q("UPDATE virtualizor_vps SET ip_read_at = UTC_TIMESTAMP() - INTERVAL 30 HOUR WHERE server_id = ? AND vpsid = '103'", [$sid]);
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 1]);
$g = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($g['103']['ip_stale'] ?? true) === false && array_key_exists('ip_age_seconds', $g['103'] ?? []) && $g['103']['ip_age_seconds'] === null && ($g['103']['addresses'][0]['ip'] ?? null) === '192.0.2.61',
    'an active override is never stale and has no age, however old its stored read time: ' . json_encode($g['103'] ?? null));
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 24]);
$http('PUT', "/api/proxmox/guests/{$guestId('103')}/ips", ['ips' => null]);
$http('POST', '/api/proxmox/sync');

// 4c. A guest with no address source is still a guest whose name and OS follow its config: the
// address cache decides only about addresses.
$setState(static function (array &$s): void {
    $s['guests'][] = ['vmid' => 105, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'bare-guest', 'status' => 'running', 'maxcpu' => 2, 'cpu' => 0.0,
        'maxmem' => 1073741824, 'mem' => 0, 'maxdisk' => 10737418240, 'disk' => 0,
        'config' => ['name' => 'bare-guest', 'ostype' => 'l26', 'net0' => 'virtio=BC:24:11:00:01:05,bridge=vmbr0']];
});
$http('POST', '/api/proxmox/sync');
$before105 = $q("SELECT hostname, os_name, ipv4, ip_source FROM virtualizor_vps WHERE server_id = ? AND vpsid = '105'", [$sid])->fetch();
$ok(($before105['ip_source'] ?? null) === 'none' && ($before105['hostname'] ?? null) === 'bare-guest',
    'the new fixture guest has a name and no address source at all: ' . json_encode($before105));
$setState(static function (array &$s): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 105) {
            $g['name'] = 'bare-renamed';
            $g['config']['name'] = 'bare-renamed';
            $g['config']['ostype'] = 'win11';
        }
    }
});
$http('POST', '/api/proxmox/sync');
$after105 = $q("SELECT hostname, os_name, ipv4, ip_source FROM virtualizor_vps WHERE server_id = ? AND vpsid = '105'", [$sid])->fetch();
$ok(($after105['hostname'] ?? null) === 'bare-renamed' && ($after105['os_name'] ?? null) === 'win11'
    && $after105['ipv4'] === $before105['ipv4'] && $after105['ip_source'] === 'none',
    'a guest with no address source still takes a new name and OS from its config, and its address set stays empty: ' . json_encode([$before105, $after105]));
$setState(static function (array &$s): void {
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => (int) $g['vmid'] !== 105));
});
$http('POST', '/api/proxmox/sync');

// 5. The staleness window: older than the window is marked stale, 0 never is.
$r = $http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 1]);
$ok($r['status'] === 200 && ($r['json']['settings']['ip_stale_hours'] ?? null) === 1, 'the staleness window is saved');
$q("UPDATE virtualizor_vps SET ip_read_at = UTC_TIMESTAMP() - INTERVAL 3 HOUR WHERE server_id = ? AND vpsid = '100'", [$sid]);
$g = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($g['100']['ip_stale'] ?? false) === true && ($g['100']['ip_age_seconds'] ?? 0) >= 10800, 'a set read 3h ago is stale past a 1h window: ' . json_encode($g['100'] ?? null));
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 0]);
$g = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($g['100']['ip_stale'] ?? true) === false, '0 = never stale');
// 6. A set left behind by a cleared override ages like any other: the exemption follows the override
// that exists now, not the source stored on the row.
$q("UPDATE virtualizor_vps SET ip_override = NULL, ip_source = 'override', ip_read_at = UTC_TIMESTAMP() - INTERVAL 30 HOUR WHERE server_id = ? AND vpsid = '104'", [$sid]);
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 1]);
$g = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid');
$ok(($g['104']['ip_stale'] ?? false) === true && ($g['104']['ip_age_seconds'] ?? 0) >= 86400,
    'a set left by a cleared override goes stale past the window: ' . json_encode($g['104'] ?? null));
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 24]);
$http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => 24]);
$r = $http('PUT', '/api/proxmox/settings', ['ip_stale_hours' => -1]);
$ok($r['status'] === 422, "a negative window is refused ({$r['status']})");

// 6. A guest that disappears is still removed and its addresses orphaned, cache and all.
$cached = $row100();
$setState(static function (array &$s): void {
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => (int) $g['vmid'] !== 100));
});
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok($q('SELECT removed_at FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$sid, '100'])->fetchColumn() !== null
    && ($links()['192.0.2.77'] ?? '') === "100@{$sid}!orphan" && ($srv['vps_removed'] ?? 0) === 1,
    'a vanished guest is removed and its cached address orphaned: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'vps_removed', 'orphaned']))));
$setState(static function (array &$s) use ($eth): void {
    $s['guests'][] = ['vmid' => 100, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'web-agent', 'status' => 'running', 'maxcpu' => 4, 'cpu' => 0.031,
        'maxmem' => 4294967296, 'mem' => 1800 * 1048576, 'maxdisk' => 42949672960, 'disk' => 0, 'netin' => 123456789, 'netout' => 98765432, 'tags' => 'web',
        'config' => ['name' => 'web-agent', 'ostype' => 'l26', 'agent' => '1', 'net0' => 'virtio=BC:24:11:00:01:00,bridge=vmbr0'],
        'agent' => [
            ['name' => 'lo', 'ip-addresses' => [['ip-address' => '127.0.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 8], ['ip-address' => '::1', 'ip-address-type' => 'ipv6', 'prefix' => 128]]],
            ['name' => 'eth0', 'ip-addresses' => [
                ['ip-address' => '192.0.2.10', 'ip-address-type' => 'ipv4', 'prefix' => 24],
                ['ip-address' => '2001:db8::10', 'ip-address-type' => 'ipv6', 'prefix' => 64],
                ['ip-address' => 'fe80::be24:11ff:fe00:100', 'ip-address-type' => 'ipv6', 'prefix' => 64],
            ]],
        ]];
});
$http('POST', '/api/proxmox/sync');
$ok($row100()['ipv4'] === '["192.0.2.10"]' && $link100('192.0.2.10') === "100@{$sid}", 'the guest comes back: read again and relinked');

// ---------------------------------------------------------------------------------------------
$step('Filtered links: a removed guest and a vanished public address still follow the stale policy');
$q("INSERT INTO subnets (tenant_id, cidr, name) VALUES (?, '10.1.2.0/24', 'DOCKER')", [$tid]);
$r = $put(['classes' => array_merge($allOn, ['private_ipv4' => false]), 'custom' => '']);
$r = $http('POST', '/api/proxmox/sync');
$ok(($links()['10.1.2.3'] ?? '') === "104@{$sid}", 'private IPv4 off: the private address inside a subnet is added and linked');
$r = $put(['classes' => $allOn, 'custom' => '']);
// The stored set still holds 10.1.2.3 (the cache); the filter is applied again when it is served, so
// switching the class on hides it at once, without waiting for a sync.
$g104 = array_column($http('GET', '/api/proxmox/guests')['json']['guests'] ?? [], null, 'vpsid')['104'] ?? [];
$ok(($g104['ipv4'] ?? null) === [] && ($g104['unowned'] ?? -1) === 0 && str_contains((string) $q("SELECT ipv4 FROM virtualizor_vps WHERE server_id = ? AND vpsid = '104'", [$sid])->fetchColumn(), '10.1.2.3'),
    'an address cached while the class was off is hidden the moment it is switched on, before any sync: ' . json_encode($g104));
$r = $http('POST', '/api/proxmox/sync');
$ok(($links()['10.1.2.3'] ?? '') === "104@{$sid}", 'private IPv4 back on: the guest still reports it, so the link is kept (not orphaned)');
$setState(static function (array &$s): void {
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => (int) $g['vmid'] !== 104));
});
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($links()['10.1.2.3'] ?? '') === "104@{$sid}!orphan" && ($srv['orphaned'] ?? 0) === 1,
    'a guest that disappears is removed and its link inside an ignored range is orphaned: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'orphaned', 'vps_removed']))));
$setState(static function (array &$s): void {
    foreach ($s['guests'] as &$g) {
        if ((int) $g['vmid'] === 103) {
            $g['agent'] = [['name' => 'eth0', 'ip-addresses' => [['ip-address' => '10.1.2.9', 'ip-address-type' => 'ipv4', 'prefix' => 24]]]];
        }
    }
});
$r = $http('POST', '/api/proxmox/sync');
$srv = $r['json']['servers'][0] ?? [];
$ok(($links()['192.0.2.60'] ?? '') === "103@{$sid}!orphan" && ($srv['orphaned'] ?? 0) === 1,
    'a guest that now reports only ignored addresses still orphans its vanished public address: ' . json_encode(array_intersect_key($srv, array_flip(['status', 'orphaned', 'kept']))));

// ---------------------------------------------------------------------------------------------
$step('Remove the server: guests deleted, IPs keep their status and lose the link');
$r = $http('DELETE', "/api/proxmox/servers/{$sid}");
$ok($r['status'] === 200, 'removed');
$ok((int) $q('SELECT COUNT(*) FROM virtualizor_vps WHERE server_id = ?', [$sid])->fetchColumn() === 0 && $links() === [], 'no guest record and no link left: ' . json_encode($links()));
$ok($q("SELECT status FROM ip_addresses WHERE ip = '192.0.2.10'")->fetchColumn() === 'free', '192.0.2.10 keeps its status');
$r = $http('POST', '/api/proxmox/guests/' . 1 . '/power', ['action' => 'start']);
$ok($r['status'] === 404, "a power action on a removed guest is a 404 ({$r['status']})");

$appended = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($appended, 'TenantScopeError'), 'the guard log has no TenantScopeError');
$appLog = (string) @file_get_contents("{$tmp}/app.log");
$ok(!str_contains($appLog, SECRET) && !str_contains($appLog, RO_SECRET), 'the app log never contains a token secret');
$ok(!preg_match('/PHP (Fatal|Warning|Notice|Deprecated)/', $appLog), 'the app log has no PHP warnings: ' . substr(implode("\n", preg_grep('/PHP (Fatal|Warning|Notice|Deprecated)/', explode("\n", $appLog))), 0, 800));

fwrite(STDOUT, "\n");
if ($failures) {
    fwrite(STDOUT, count($failures) . " of {$checks} checks failed.\n");
    exit(1);
}
fwrite(STDOUT, "{$checks} checks, 0 failed.\n");
