<?php

declare(strict_types=1);

/*
 * Setting an IP free asks the hypervisor first (App\Hypervisor\FreeGuard), against
 * tests/fake-proxmox.php and tests/stubs/virtualizor-api.php, the real app on `php -S` and a fresh
 * database:
 *
 *   no guest link: freed without a request; a running guest (Proxmox and Virtualizor): 409 naming
 *   the server, guest and state, nothing changes; a stopped or suspended guest: kept allocated,
 *   recorded offline, no alert, and the guest-alert hold behaves afterwards (a scan holds, a start
 *   swallows the recovery); a guest gone (live): freed and unlinked, the orphan review too; a link to
 *   a server no longer configured: freed and unlinked without a request; unreachable (HTTP 500,
 *   connection refused), permission refused (403, Virtualizor API error) and a token that cannot see
 *   every guest: refused when the sync state is stale, never freed; a fresh sync state stands in and
 *   the answer says so; an unknown state is refused; a bulk update with one blocked row frees
 *   nothing and lists each blocked IP; every route that writes status (edit, bulk, import, both
 *   orphan reviews, an API key) goes through the guard, and a source scan fails on any new writer of
 *   ip_addresses.status; tenant isolation: another tenant's IPs are 404 and a link carrying another
 *   tenant's server id never uses that server's token; the per-user check limit refuses with 429.
 *
 *   scripts/check-free-guard.sh        (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/free-guard.php           (DB_* must point at a missing or empty database; the
 *                                       Virtualizor stub takes 127.0.0.1:4085)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)),
    'PROXMOX_TIMEOUT' => '2', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Hypervisor\FreeGuard;
use App\Hypervisor\GuestState;
use App\Proxmox\Servers as ProxmoxServers;
use App\Proxmox\Sync as ProxmoxSync;
use App\Scanner\Scanner;
use App\Support\Database;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Virtualizor\Servers as VirtualizorServers;
use App\Virtualizor\Sync as VirtualizorSync;

const PASSWORD = 'free-guard-pass-1';
const SECRET = '11111111-2222-4333-8444-555555555555';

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
$sh = static function (string $command, ?string $stdin = null) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-free-guard-' . getmypid();
@mkdir($tmp);
$procs = [];
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (tenant A), tenant B, TEST-NET subnets');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php fg-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$subnet = static fn (int $t, string $cidr) => (int) Tenant::run($t, static fn () => Database::run('INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, ?, ?)', [$cidr, 'TEST ' . $cidr])->lastInsertRowid);
$sA = $subnet($tA, '192.0.2.0/24');
$sAv = $subnet($tA, '203.0.113.0/24');
$sB = $subnet($tB, '192.0.2.0/24');
foreach ([$tA, $tB] as $t) {
    Tenant::run($t, static fn () => Settings::set('virtualizor_sync_interval', '0'));
}
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$addIp = static fn (int $t, int $s, string $ip, string $status = 'in_use') => (int) Tenant::run($t, static fn () => Database::run(
    "INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, open_ports) VALUES (@tenant, ?, ?, ?, '[]')", [$s, $ip, $status]
)->lastInsertRowid);
$plain = $addIp($tA, $sA, '192.0.2.99');
$plain2 = $addIp($tA, $sA, '192.0.2.98');
$bTwin = $addIp($tB, $sB, '192.0.2.10');

// ---------------------------------------------------------------------------------------------
$step('Fake Proxmox and Virtualizor stub (tenant A), first sync of each');
$probe = stream_socket_server('tcp://127.0.0.1:0');
$pvePort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$pveState = "{$tmp}/pve.json";
$pveLog = "{$tmp}/pve.log";
$procs[] = proc_open([PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$pvePort}", "--state={$pveState}", "--log={$pveLog}", '--init'],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/pve.out", 'a'], 2 => ['file', "{$tmp}/pve.out", 'a']], $p1, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $pvePort); $i++) {
    usleep(100_000);
}
$pve = static function (callable $fn) use ($pveState): void {
    $s = json_decode((string) file_get_contents($pveState), true);
    $fn($s);
    file_put_contents($pveState, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
};
$pveGuest = static function (int $vmid, array $set) use ($pve): void {
    $pve(static function (array &$s) use ($vmid, $set): void {
        foreach ($s['guests'] as &$g) {
            if ((int) $g['vmid'] === $vmid) {
                $g = array_merge($g, $set);
            }
        }
    });
};
$pve(static function (array &$s): void {
    $s['guests'][] = ['vmid' => 103, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'paused-vm', 'status' => 'running', 'qmpstatus' => 'paused', 'maxcpu' => 1, 'maxmem' => 1073741824, 'mem' => 0,
        'config' => ['name' => 'paused-vm', 'ostype' => 'l26', 'ipconfig0' => 'ip=192.0.2.40/24', 'net0' => 'virtio=BC:24:11:00:01:03,bridge=vmbr0']];
    $s['guests'][] = ['vmid' => 104, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'odd-vm', 'status' => 'stopped', 'maxcpu' => 1, 'maxmem' => 1073741824, 'mem' => 0,
        'config' => ['name' => 'odd-vm', 'ostype' => 'l26', 'ipconfig0' => 'ip=192.0.2.50/24', 'net0' => 'virtio=BC:24:11:00:01:04,bridge=vmbr0']];
});
$pveLines = static fn () => count(file($pveLog) ?: []);

$vpsFile = "{$tmp}/vps.json";
$stubLog = "{$tmp}/stub.log";
$vps = ['key-a' => [
    ['vpsid' => 501, 'hostname' => 'run.example.test', 'ips' => ['203.0.113.5']],
    ['vpsid' => 502, 'hostname' => 'stop.example.test', 'ips' => ['203.0.113.6'], 'state' => 'stopped'],
    ['vpsid' => 503, 'hostname' => 'susp.example.test', 'ips' => ['203.0.113.7'], 'state' => 'suspended'],
    ['vpsid' => 504, 'hostname' => 'gone.example.test', 'ips' => ['203.0.113.8']],
    ['vpsid' => 505, 'hostname' => 'odd.example.test', 'ips' => ['203.0.113.9']],
]];
file_put_contents($vpsFile, json_encode($vps));
$procs[] = proc_open('exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' STUB_LOG=' . escapeshellarg($stubLog) . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/stub.out", 'a'], 2 => ['file', "{$tmp}/stub.out", 'a']], $p2, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', 4085); $i++) {
    usleep(100_000);
}
$ok((bool) @fsockopen('127.0.0.1', 4085), 'the Virtualizor stub listens on 4085 (is another suite holding the port?)') || exit(1);
$stubLines = static fn () => count(file($stubLog) ?: []);
$setVps = static function (callable $fn) use ($vpsFile): void {
    $c = json_decode((string) file_get_contents($vpsFile), true);
    $fn($c);
    file_put_contents($vpsFile, json_encode($c), LOCK_EX);
};

$pveId = Tenant::run($tA, static fn () => ProxmoxServers::create('pve-lab', '127.0.0.1', $pvePort, false, 'roxipam@pve!sync', SECRET, null));
$virtId = Tenant::run($tA, static fn () => VirtualizorServers::create('virt-lab', '127.0.0.1', 'key-a', 'x', null));
$r = Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));
$ok(($r['servers'][0]['status'] ?? null) === 'ok', 'Proxmox sync ok: ' . json_encode($r['servers'][0]['status'] ?? $r));
$r = Tenant::run($tA, static fn () => VirtualizorSync::run('manual'));
$ok(($r['servers'][0]['status'] ?? null) === 'ok', 'Virtualizor sync ok: ' . json_encode($r['servers'][0] ?? $r));
$row = static fn (int $id, ?int $t = null) => Tenant::run($t ?? $tA, static fn () => Database::get('SELECT * FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$id]));
$idOf = static fn (string $ip) => (int) Tenant::run($tA, static fn () => Database::scalar('SELECT id FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?', [$ip]));
$ids = [];
foreach (['192.0.2.10' => '100', '192.0.2.20' => '102', '192.0.2.30' => '200', '192.0.2.40' => '103', '192.0.2.50' => '104',
    '203.0.113.5' => '501', '203.0.113.6' => '502', '203.0.113.7' => '503', '203.0.113.8' => '504', '203.0.113.9' => '505'] as $ip => $vmid) {
    $ids[$ip] = $idOf($ip);
    $ok($ids[$ip] > 0 && $row($ids[$ip])['vmid'] === $vmid, "{$ip} linked to guest {$vmid}");
}
foreach ($ids as $id) {
    Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET status = 'in_use' WHERE id = ? AND tenant_id = @tenant", [$id]));
}

// ---------------------------------------------------------------------------------------------
$step('The app on php -S, admin signed in');
$port = random_int(20000, 40000);
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '2', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $p3, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$cookie = null;
$http = static function (string $method, string $path, ?array $body = null, array $extra = []) use ($base, &$cookie): array {
    $headers = array_merge(['Accept: application/json', 'X-Requested-With: XMLHttpRequest'], $extra);
    if ($cookie !== null && $extra === []) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 60,
    ]]));
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if ($extra === [] && preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp];
};
$r = $http('POST', '/api/auth/login', ['username' => 'fg-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200, "admin logs in ({$r['status']})") || exit(1);
$free = static fn (int $id, array $more = []) => $http('PUT', "/api/ips/{$id}", ['status' => 'free'] + $more);
$notifications = static fn () => (int) Tenant::run($tA, static fn () => Database::scalar('SELECT COUNT(*) FROM notifications WHERE tenant_id = @tenant', [], 0));
$audits = static fn (string $ip) => Tenant::run($tA, static fn () => Database::all("SELECT details FROM audit_log WHERE tenant_id = @tenant AND action = 'ip.free_check' AND target = ? ORDER BY id", [$ip]));
$snap = static fn (int $id) => array_intersect_key($row($id), array_flip(['status', 'vmid', 'virt_server_id', 'vname', 'vserver', 'virt_orphaned_at', 'guest_alert']));

// ---------------------------------------------------------------------------------------------
$step('No guest link: freed with no hypervisor call');
[$pl, $sl] = [$pveLines(), $stubLines()];
$r = $free($plain);
$ok($r['status'] === 200 && $row($plain)['status'] === 'free' && ($r['json']['free_check']['code'] ?? null) === 'no_guest' && $r['json']['free_check']['source'] === 'none', 'an unlinked IP is freed: ' . $r['body']);
$ok($pveLines() === $pl && $stubLines() === $sl, 'and neither hypervisor was asked');
$r = $http('PUT', "/api/ips/{$plain}", ['status' => 'gone']);
$ok($r['status'] === 422, 'an unknown status is refused with 422');
$r = $http('PUT', '/api/ips/bulk', ['ids' => [$plain], 'status' => "free' OR 1=1"]);
$ok($r['status'] === 422, 'the bulk update refuses an unknown status too');

// ---------------------------------------------------------------------------------------------
$step('Running guest: refused with the server, guest and state, nothing changes');
foreach (['192.0.2.10' => ['pve-lab', 'web-agent', 'running'], '203.0.113.5' => ['virt-lab', 'v501', 'running']] as $ip => [$srv, $name, $state]) {
    $before = $snap($ids[$ip]);
    $pl = $pveLines();
    $r = $free($ids[$ip]);
    $c = $r['json']['free_check'] ?? [];
    $ok($r['status'] === 409 && ($c['code'] ?? null) === 'guest_running' && $c['source'] === 'live', "{$ip}: 409 guest_running from a live answer: " . $r['body']);
    $ok(str_contains((string) ($r['json']['error'] ?? ''), $srv) && str_contains((string) $r['json']['error'], $name) && str_contains((string) $r['json']['error'], $state), "{$ip}: the refusal names {$srv}, {$name} and {$state}: " . ($r['json']['error'] ?? ''));
    $ok($snap($ids[$ip]) === $before, "{$ip}: nothing changed");
    $a = $audits($ip);
    $last = json_decode((string) end($a)['details'], true);
    $ok(($last['outcome'] ?? null) === 'blocked' && ($last['server'] ?? null) === $srv && str_contains((string) ($last['answer'] ?? ''), 'running'), "{$ip}: the audit log keeps what the hypervisor answered: " . json_encode($last));
}
$ok($pveLines() > $pl - 1, 'the Proxmox check was a live request');
$log = (string) file_get_contents($pveLog);
$ok(str_contains($log, 'GET /api2/json/cluster/resources?type=vm') && !preg_match('#^(POST|PUT|DELETE) #m', $log), 'the Proxmox check only sent GETs');
$ok(!preg_match('/action=/', (string) file_get_contents($stubLog)), 'the Virtualizor check sent no action');

$r = $http('PUT', "/api/ips/{$ids['192.0.2.10']}", ['hostname' => 'web-agent.example.test']);
$ok($r['status'] === 200 && $row($ids['192.0.2.10'])['hostname'] === 'web-agent.example.test' && $row($ids['192.0.2.10'])['status'] === 'in_use', 'an edit that does not ask for free is not checked');

// ---------------------------------------------------------------------------------------------
$step('Stopped and suspended guests: kept allocated, recorded offline, no alert');
$n0 = $notifications();
foreach (['192.0.2.20' => ['102', 'stopped'], '192.0.2.40' => ['103', 'suspended'], '203.0.113.6' => ['502', 'stopped'], '203.0.113.7' => ['503', 'suspended']] as $ip => [$vmid, $state]) {
    $r = $free($ids[$ip]);
    $c = $r['json']['free_check'] ?? [];
    $after = $row($ids[$ip]);
    $ok($r['status'] === 200 && ($c['outcome'] ?? null) === 'offline' && ($c['guest']['state'] ?? null) === $state && $c['source'] === 'live', "{$ip}: outcome offline, guest {$state}: " . $r['body']);
    $ok($after['vmid'] === $vmid && $after['virt_server_id'] !== null && $after['status'] === 'free', "{$ip}: the link stays, status records not answering");
    $ok(str_contains($c['reason'] ?? '', 'not gone') && str_contains($c['reason'] ?? '', 'offline instead of free'), "{$ip}: the answer says so in words: " . ($c['reason'] ?? ''));
    $hist = Tenant::run($tA, static fn () => Database::get('SELECT details FROM ip_history WHERE tenant_id = @tenant AND ip_id = ? ORDER BY id DESC LIMIT 1', [$ids[$ip]]));
    $ok(str_contains((string) $hist['details'], 'kept allocated and recorded offline'), "{$ip}: the IP history says it was kept: " . $hist['details']);
}
$ok($notifications() === $n0, 'no notification was raised');
$g = $http('GET', "/api/ips/{$ids['192.0.2.20']}")['json'];
$ok(($g['allocation'] ?? null) === 'allocated' && ($g['power'] ?? null) === 'stopped' && $g['status'] === 'free', 'the IP reads allocated, stopped, not answering (shown as Offline, expected offline)');
$ok(str_starts_with((string) $row($ids['192.0.2.20'])['guest_alert'], 'expected:'), 'the guest-alert hold is expected offline');
$p40 = $http('GET', "/api/ips/{$ids['192.0.2.40']}")['json'];
$ok(($p40['power'] === 'stopped') === str_starts_with((string) $row($ids['192.0.2.40'])['guest_alert'], 'expected:'), 'the paused guest holds expected offline exactly when its stored power reads stopped (unknown never suppresses): ' . $p40['power'] . ' / ' . var_export($row($ids['192.0.2.40'])['guest_alert'], true));

$step('The guest-alert hold afterwards');
$scanAt = static function (string $ip, bool $up) use ($tA): void {
    Tenant::run($tA, static function () use ($ip, $up): void {
        $pre = (Scanner::localContext()['previousState'])([$ip]);
        $host = ['ip' => $ip, 'hostname' => '', 'status' => $up ? 'in_use' : 'free', 'os' => 'unknown', 'ports' => [], 'latency' => null, 'scan_reason' => 'test', '_score' => $up ? 60 : 0];
        Scanner::persistResults(1, [$ip], [$host], $pre, null, false, gmdate('Y-m-d H:i:s'));
    });
};
$scanAt('192.0.2.20', false);
$ok($notifications() === $n0, 'a scan that finds the address down raises nothing (held)');
$pveGuest(102, ['status' => 'running']);
Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));
$scanAt('192.0.2.20', true);
$ok($notifications() === $n0, 'the guest starts and the address answers: no recovery for an outage that was never raised');
$ok(str_starts_with((string) $row($ids['192.0.2.20'])['guest_alert'], 'quiet:') || $row($ids['192.0.2.20'])['guest_alert'] === null, 'the hold moved on: ' . var_export($row($ids['192.0.2.20'])['guest_alert'], true));
$pveGuest(102, ['status' => 'stopped']);
Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));

// ---------------------------------------------------------------------------------------------
$step('Guest gone (live): freed and the dead link dropped; also through the orphan review');
$setVps(static function (array &$c): void {
    $c['key-a'] = array_values(array_filter($c['key-a'], static fn ($v) => $v['vpsid'] !== 504));
});
$pve(static function (array &$s): void {
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => (int) $g['vmid'] !== 200));
});
$r = $free($ids['203.0.113.8']);
$after = $row($ids['203.0.113.8']);
$ok($r['status'] === 200 && ($r['json']['free_check']['code'] ?? null) === 'guest_gone' && $after['status'] === 'free' && $after['vmid'] === null && $after['virt_server_id'] === null, 'Virtualizor: a VPS absent from vs_status and from the complete list is freed and unlinked: ' . $r['body']);
Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));
$o = $row($ids['192.0.2.30']);
$ok($o['virt_orphaned_at'] !== null && $o['vmid'] === '200', 'Proxmox: the sync flags 192.0.2.30 orphaned (guest 200 gone)');
$r = $http('POST', "/api/proxmox/orphans/{$ids['192.0.2.30']}", ['action' => 'free']);
$after = $row($ids['192.0.2.30']);
$ok($r['status'] === 200 && ($r['json']['free_check']['code'] ?? null) === 'guest_gone' && $after['status'] === 'free' && $after['vmid'] === null, 'the orphan review frees it once Proxmox confirms the guest is gone: ' . $r['body']);

$step('Orphan review of a guest that still exists: not freed');
Tenant::run($tA, static fn () => Database::run('UPDATE ip_addresses SET virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$ids['192.0.2.10']]));
$before = $snap($ids['192.0.2.10']);
$r = $http('POST', "/api/proxmox/orphans/{$ids['192.0.2.10']}", ['action' => 'free']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'guest_running' && $snap($ids['192.0.2.10']) === $before, 'Proxmox orphan review of a running guest: 409, nothing changed: ' . $r['body']);
Tenant::run($tA, static fn () => Database::run('UPDATE ip_addresses SET virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$ids['203.0.113.6']]));
$r = $http('POST', "/api/virtualizor/orphans/{$ids['203.0.113.6']}", ['action' => 'free']);
$ok($r['status'] === 200 && ($r['json']['outcome'] ?? null) === 'offline' && $row($ids['203.0.113.6'])['vmid'] === '502', 'Virtualizor orphan review of a stopped VPS: kept allocated, offline: ' . $r['body']);
Tenant::run($tA, static fn () => Database::run('UPDATE ip_addresses SET virt_orphaned_at = NULL WHERE id IN (?, ?) AND tenant_id = @tenant', [$ids['192.0.2.10'], $ids['203.0.113.6']]));

// ---------------------------------------------------------------------------------------------
$step('A link to a server no longer configured: freed without a request');
$ghost = $addIp($tA, $sA, '192.0.2.60');
Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET vmid = '777', vname = 'old', vserver = 'retired', virt_server_id = 99999 WHERE id = ? AND tenant_id = @tenant", [$ghost]));
[$pl, $sl] = [$pveLines(), $stubLines()];
$r = $free($ghost);
$ok($r['status'] === 200 && ($r['json']['free_check']['code'] ?? null) === 'no_server' && $row($ghost)['vmid'] === null && $row($ghost)['status'] === 'free', 'no configured server: freed and unlinked: ' . $r['body']);
$ok($pveLines() === $pl && $stubLines() === $sl, 'nobody was asked');

// ---------------------------------------------------------------------------------------------
$step('Unreachable and permission refused: never freed on an unknown; a fresh sync stands in and says so');
$resetLimit = static fn () => $q("DELETE FROM auth_throttle WHERE kind = 'hv-check-user'");
$resetLimit();
$stale = static fn (array $vmids, int $server) => Tenant::run($tA, static fn () => Database::run(
    'UPDATE virtualizor_vps SET last_synced_at = UTC_TIMESTAMP() - INTERVAL 3 HOUR WHERE tenant_id = @tenant AND server_id = ? AND vpsid IN (' . implode(',', array_fill(0, count($vmids), '?')) . ')',
    [$server, ...$vmids]
));
$pve(static function (array &$s): void {
    $s['faults'] = ['GET /cluster/resources' => '500'];
});
$r = $free($ids['192.0.2.20']);
$c = $r['json']['free_check'] ?? [];
$ok($r['status'] === 200 && $c['outcome'] === 'offline' && $c['source'] === 'sync' && str_contains((string) $c['error'], 'HTTP 500'), 'Proxmox HTTP 500, fresh sync says stopped: offline from the last sync, and the answer says so: ' . $r['body']);
$r = $free($ids['192.0.2.10']);
$ok($r['status'] === 409 && ($r['json']['free_check']['source'] ?? null) === 'sync' && $r['json']['code'] === 'guest_running', 'Proxmox HTTP 500, fresh sync says running: refused from the last sync: ' . $r['body']);
$stale(['100', '102', '104'], $pveId);
foreach (['192.0.2.10', '192.0.2.20', '192.0.2.50'] as $ip) {
    $before = $snap($ids[$ip]);
    $r = $free($ids[$ip]);
    $ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'unreachable' && str_contains((string) $r['json']['error'], 'never frees') && $snap($ids[$ip]) === $before, "{$ip}: HTTP 500 and a stale sync: refused (unreachable), nothing changed: " . ($r['json']['error'] ?? $r['body']));
}
$pve(static function (array &$s): void {
    $s['faults'] = ['GET /cluster/resources' => '403'];
});
$r = $free($ids['192.0.2.50']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'permission_refused' && str_contains((string) $r['json']['error'], 'VM.Audit'), 'Proxmox 403: refused as permission refused, naming the privilege: ' . ($r['json']['error'] ?? $r['body']));
$pve(static function (array &$s): void {
    $s['faults'] = [];
});
Tenant::run($tA, static fn () => Database::run('UPDATE virtualizor_servers SET api_port = ? WHERE id = ? AND tenant_id = @tenant', [1, $pveId]));
$r = $free($ids['192.0.2.50']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'unreachable' && str_contains((string) $r['json']['error'], 'Cannot connect'), 'Proxmox connection refused: refused as unreachable: ' . ($r['json']['error'] ?? $r['body']));
Tenant::run($tA, static fn () => Database::run('UPDATE virtualizor_servers SET api_port = ? WHERE id = ? AND tenant_id = @tenant', [$pvePort, $pveId]));

$step('A token that cannot see every guest: a missing guest is hidden, not gone');
$srvRow = Tenant::run($tA, static fn () => ProxmoxServers::row($pveId));
Tenant::run($tA, static fn () => ProxmoxServers::update($srvRow, 'pve-lab', '127.0.0.1', $pvePort, false, 'bare@pve!none', 'cccccccc-dddd-4eee-8fff-000000000000'));
$before = $snap($ids['192.0.2.50']);
$r = $free($ids['192.0.2.50']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'permission_refused' && str_contains((string) $r['json']['error'], 'may only be hidden') && $snap($ids['192.0.2.50']) === $before, 'an empty list from a token without VM.Audit never frees: ' . ($r['json']['error'] ?? $r['body']));
$srvRow = Tenant::run($tA, static fn () => ProxmoxServers::row($pveId));
Tenant::run($tA, static fn () => ProxmoxServers::update($srvRow, 'pve-lab', '127.0.0.1', $pvePort, false, 'roxipam@pve!sync', SECRET));

$step('Unknown state: refused');
$pveGuest(104, ['status' => 'unknown']);
$r = $free($ids['192.0.2.50']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'state_unknown' && str_contains((string) $r['json']['error'], '"unknown"'), 'a Proxmox guest in an unknown state: refused: ' . ($r['json']['error'] ?? $r['body']));
$pveGuest(104, ['status' => 'stopped']);
$setVps(static function (array &$c): void {
    $c['_faults'] = ['status' => 'json:{"status":{"505":{"status":"7"}}}'];
});
$r = $free($ids['203.0.113.9']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'state_unknown', 'a Virtualizor VPS whose power state is not 0, 1 or 2: refused: ' . ($r['json']['error'] ?? $r['body']));

$step('Virtualizor unreachable and refused');
$stale(['501', '502', '505'], $virtId);
$setVps(static function (array &$c): void {
    $c['_faults'] = ['status' => 'error', 'list' => 'error'];
});
$r = $free($ids['203.0.113.6']);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'permission_refused' && $row($ids['203.0.113.6'])['vmid'] === '502', 'Virtualizor API error (refused) and a stale sync: refused: ' . ($r['json']['error'] ?? $r['body']));
$setVps(static function (array &$c): void {
    unset($c['_faults']);
});
Tenant::run($tA, static fn () => Database::run("UPDATE virtualizor_servers SET host = 'localhost' WHERE id = ? AND tenant_id = @tenant", [$virtId]));
$r = $free($ids['203.0.113.6']);
$ok($r['status'] === 409 && in_array($r['json']['code'] ?? null, ['permission_refused', 'unreachable'], true) && $row($ids['203.0.113.6'])['vmid'] === '502', 'a server whose credentials no longer open (host changed under the seal): refused: ' . ($r['json']['error'] ?? $r['body']));
Tenant::run($tA, static fn () => Database::run("UPDATE virtualizor_servers SET host = '127.0.0.1' WHERE id = ? AND tenant_id = @tenant", [$virtId]));
Tenant::run($tA, static fn () => VirtualizorSync::run('manual'));
Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));

// ---------------------------------------------------------------------------------------------
$step('Bulk: all or nothing, each blocked IP listed with its reason');
$resetLimit();
foreach ([$plain, $plain2, $ids['192.0.2.20'], $ids['203.0.113.6']] as $id) {
    Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET status = 'in_use', guest_alert = NULL WHERE id = ? AND tenant_id = @tenant", [$id]));
}
$set = [$plain, $plain2, $ids['192.0.2.20'], $ids['192.0.2.10'], $ids['203.0.113.5'], $ids['203.0.113.6']];
$before = array_map($snap, $set);
$r = $http('PUT', '/api/ips/bulk', ['ids' => $set, 'status' => 'free', 'notes' => 'bulk note']);
$blocked = array_column($r['json']['blocked'] ?? [], 'code', 'ip');
$ok($r['status'] === 409 && $blocked === ['192.0.2.10' => 'guest_running', '203.0.113.5' => 'guest_running'], 'a mixed bulk is refused, listing both running guests: ' . substr($r['body'], 0, 400));
$ok(array_map($snap, $set) === $before, 'nothing was changed, not even the free-able rows');
$ok(!in_array('bulk note', array_map(static fn ($id) => $row($id)['notes'], $set), true), 'and the notes were not written');
$ok(str_contains((string) ($r['json']['error'] ?? ''), '2 of 6'), 'the message counts them: ' . ($r['json']['error'] ?? ''));
$set = [$plain, $plain2, $ids['192.0.2.20'], $ids['203.0.113.6']];
$r = $http('PUT', '/api/ips/bulk', ['ids' => $set, 'status' => 'free']);
$ok($r['status'] === 200 && array_column($r['json']['offline'] ?? [], 'ip') === ['192.0.2.20', '203.0.113.6'], 'without them: done, the two stopped guests listed as offline: ' . substr($r['body'], 0, 300));
$ok($row($plain)['status'] === 'free' && $row($ids['192.0.2.20'])['vmid'] === '102' && $row($ids['203.0.113.6'])['vmid'] === '502', 'unlinked rows freed, stopped guests kept allocated');

// ---------------------------------------------------------------------------------------------
$step('No path around the guard');
$before = $snap($ids['192.0.2.10']);
$r = $http('POST', '/api/ips/import', ['subnet_id' => $sA, 'ips' => [['ip' => '192.0.2.10', 'status' => 'free']]]);
$ok($r['status'] === 200 && $snap($ids['192.0.2.10']) === $before, 'import never overwrites an existing (linked) row');
$r = $http('POST', '/api/apikeys', ['name' => 'fg-key', 'password' => PASSWORD]);
$key = (string) ($r['json']['key'] ?? '');
$ok($key !== '', 'an API key is created');
$r = $http('PUT', "/api/ips/{$ids['192.0.2.10']}", ['status' => 'free'], ['X-Api-Key: ' . $key]);
$ok($r['status'] === 409 && ($r['json']['code'] ?? null) === 'guest_running', 'through an API key: the same 409: ' . $r['status']);
$r = $http('PUT', '/api/ips/bulk', ['ids' => [$ids['192.0.2.10']], 'status' => 'free'], ['X-Api-Key: ' . $key]);
$ok($r['status'] === 409 && $snap($ids['192.0.2.10']) === $before, 'the bulk route through an API key: refused, nothing changed');
$routes = (string) file_get_contents($root . '/src/routes.php');
$writers = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root . '/src', FilesystemIterator::SKIP_DOTS)) as $f) {
    if ($f->getExtension() !== 'php') {
        continue;
    }
    $src = (string) file_get_contents($f->getPathname());
    $n = 0;
    if (preg_match_all('/UPDATE ip_addresses SET((?:(?!WHERE).){0,400})WHERE/s', $src, $m)) {
        $n += count(array_filter($m[1], static fn ($set) => (bool) preg_match('/\bstatus\s*=/', $set)));
    }
    $n += preg_match_all('/INSERT[A-Z ]* INTO ip_addresses\s*\([^)]*\bstatus\b/', $src);
    $n += preg_match_all("/'status = \\?'/", $src);
    if ($n > 0) {
        $writers[substr($f->getPathname(), strlen($root) + 1)] = $n;
    }
}
ksort($writers);
$known = [
    'src/Controllers/IpController.php' => 3,   // update (non-free statuses, or no status), bulk (non-free statuses), import (INSERT IGNORE: new rows only)
    'src/Hypervisor/FreeGuard.php' => 1,       // the guarded write
    'src/Hypervisor/Orphans.php' => 1,         // orphan review: FreeGuard first for `free`
    'src/Proxmox/Sync.php' => 2,               // new links start in_use; stale policy `free` after a complete live read
    'src/Scanner/Scanner.php' => 3,            // reachability (in_use / free = not answering); never touches a link
    'src/Support/IpRequests.php' => 1,         // an approved address request: a free, unlinked row becomes reserved
    'src/Virtualizor/Sync.php' => 2,           // as Proxmox
];
$ok($writers === $known, 'every writer of ip_addresses.status is a known one (a new writer must go through FreeGuard): ' . json_encode($writers));
$ok(preg_match_all("#'/api/ips[^']*'#", $routes) === 7 && str_contains($routes, "put('/api/ips/bulk'") && str_contains($routes, "put('/api/ips/(\\d+)'"), 'the IP routes are the known seven');

// ---------------------------------------------------------------------------------------------
$step('Tenant isolation');
$bBefore = Tenant::run($tB, static fn () => Database::get('SELECT * FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$bTwin]));
$r = $free($bTwin);
$ok($r['status'] === 404, "tenant A cannot free tenant B's 192.0.2.10 ({$r['status']})");
$r = $http('PUT', '/api/ips/bulk', ['ids' => [$bTwin, $plain], 'status' => 'free']);
$ok($r['status'] === 404, "nor through the bulk route ({$r['status']})");
Tenant::run($tB, static fn () => Database::run("UPDATE ip_addresses SET vmid = '100', virt_server_id = ? WHERE id = ? AND tenant_id = @tenant", [$pveId, $bTwin]));
$pl = $pveLines();
$d = Tenant::run($tB, static fn () => FreeGuard::decide([Database::get('SELECT * FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$bTwin])], null, 'test'));
$ok(($d[$bTwin]['code'] ?? null) === 'no_server' && $pveLines() === $pl, "a tenant B link carrying tenant A's server id resolves to no server and never uses A's token");
$ok(Tenant::run($tA, static fn () => GuestState::forIp($bTwin)) === null, "tenant A cannot read B's IP state");
$bAfter = Tenant::run($tB, static fn () => Database::get('SELECT status, notes FROM ip_addresses WHERE id = ? AND tenant_id = @tenant', [$bTwin]));
$ok($bAfter['status'] === $bBefore['status'], "tenant B's row is unchanged by A's requests");

// ---------------------------------------------------------------------------------------------
$renderState = null;
foreach ($argv as $arg) {
    if (str_starts_with($arg, '--render-state=')) {
        $renderState = substr($arg, 15);
    }
}
if ($renderState !== null) {
    $step('Render check: waiting for Chromium (tests/free-guard-render-check.mjs)');
    $resetLimit();
    foreach ([$ids['192.0.2.20'], $ids['192.0.2.10'], $plain] as $id) {
        Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET status = 'in_use', guest_alert = NULL WHERE id = ? AND tenant_id = @tenant", [$id]));
    }
    Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET hostname = 'app.example.test' WHERE id = ? AND tenant_id = @tenant", [$ids['192.0.2.20']]));
    Tenant::run($tA, static fn () => Database::run("UPDATE ip_addresses SET status = 'free', virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant", [$ids['192.0.2.50']]));
    file_put_contents($renderState, json_encode(['base' => $base, 'cookie' => $cookie, 'subnet' => $sA,
        'ips' => ['running' => $ids['192.0.2.10'], 'stopped' => $ids['192.0.2.20'], 'plain' => $plain]]));
    for ($i = 0; $i < 360 && is_file($renderState) && filesize($renderState) > 0; $i++) {
        usleep(500_000);
        clearstatcache();
    }
    clearstatcache();
    $ok(!is_file($renderState) || filesize($renderState) === 0, 'the render check finished within 3 minutes');
    $ok($row($ids['192.0.2.10'])['vmid'] === '100' && $row($ids['192.0.2.10'])['status'] === 'in_use', 'after the browser: the running guest\'s address is unchanged');
    $ok($row($ids['192.0.2.20'])['vmid'] === '102' && $row($ids['192.0.2.20'])['status'] === 'free' && str_starts_with((string) $row($ids['192.0.2.20'])['guest_alert'], 'expected:'), 'after the browser: the stopped guest\'s address is kept, offline, expected offline');
    $ok($row($plain)['status'] === 'in_use', 'after the browser: the refused bulk changed nothing');
}

$step('The per-user check limit');
$resetLimit();
$codes = [];
for ($i = 0; $i < 32; $i++) {
    $codes[] = $free($ids['192.0.2.10'])['status'];
}
$ok(in_array(429, $codes, true) && !in_array(200, $codes, true), 'past 30 checks a minute the guard answers 429 and still frees nothing: ' . implode(',', array_count_values(array_map('strval', $codes)) ? array_map(static fn ($k, $v) => "{$k}x{$v}", array_keys(array_count_values($codes)), array_count_values($codes)) : []));
$ok($row($ids['192.0.2.10'])['vmid'] === '100', 'the running guest still holds its address');

$errors = array_filter(file("{$tmp}/app.log") ?: [], static fn ($l) => preg_match('/PHP (Fatal|Warning|Notice|Deprecated)|TenantScopeError/', $l));
$ok($errors === [], 'no PHP error or tenant guard error in the app log: ' . implode(' | ', array_slice($errors, 0, 3)));

fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
