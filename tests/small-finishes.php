<?php

declare(strict_types=1);

/*
 * Small finishes (ROX-129 / ZOR-1121) on a fresh database with two tenants and TENANT_GUARD enforcing:
 *
 *   - Free counts: addresses linked to a hypervisor guest are Offline, not Free; subnet list/detail,
 *     dashboard and API counts add up (in use + reserved + offline + free = total), for CIDR subnets
 *     and custom pools, per tenant; status=free / status=offline filters agree.
 *   - ping_history retention: settings validation and audit; age cutoff (boundary kept), max-rows cap
 *     (newest kept, ties by id), both together, tenant isolation, history views after pruning, manual
 *     prune button endpoint permissions/audit, worker pruning only when enabled, worker and ping
 *     monitor heartbeats.
 *   - Health: admin/operator only (viewer/client 403, unauth 401), tenant-scoped queues/nodes/deploys,
 *     stale worker/ping/node/queue/deploy/disk/schema warnings, fresh hearts OK, no secrets or host
 *     details, and the real pages rendered in Chromium at desktop and phone widths.
 *
 *   scripts/check-small-finishes.sh          (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/small-finishes.php             (DB_* must point at a missing or empty database)
 *   php tests/small-finishes.php --no-browser (skip the Chromium render check)
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32))];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Scanner\NodeInfo;
use App\Scanner\PingHistory;
use App\Support\Database;
use App\Support\DaemonHeartbeat;
use App\Support\Health;
use App\Support\Migrator;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;

const PASSWORD = 'small-finishes-pass-1';

$noBrowser = in_array('--no-browser', array_slice($argv, 1), true);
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
$one = static fn (string $sql, array $params = []) => $q($sql, $params)->fetchColumn();
$last = static function (string $sql, array $params = []) use ($q, $pdo): int {
    $q($sql, $params);
    return (int) $pdo->lastInsertId();
};
$sh = static function (string $command, ?string $stdin = null, array $extraEnv = []) use ($root, $appEnv): array {
    $prefix = '';
    foreach ($appEnv + $extraEnv as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$tmp = sys_get_temp_dir() . '/roxipam-small-finishes-' . getmypid();
@mkdir($tmp);
register_shutdown_function(static function () use ($tmp): void {
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});

// ---------------------------------------------------------------------------------------------
$step('Install: migrate (schema v17), tenants, users, real app server');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
$ok(Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION && Migrator::VERSION === 17, 'fresh install is schema version 17');
$ok((bool) $one("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'daemon_heartbeats'", [$dbName]), 'daemon_heartbeats table exists');
$ok((bool) $one("SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'ping_history' AND INDEX_NAME = 'idx_pinghist_tenant_time'", [$dbName]), 'ping_history has the (tenant_id, checked_at) index');
[$code, $out] = $sh('bin/create-admin.php sf-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $one('SELECT id FROM tenants ORDER BY id LIMIT 1');
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());

$uidA = (int) $one("SELECT id FROM users WHERE username = 'sf-admin'");
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$addUser = static function (int $tid, string $name, string $role, int $super = 0, ?int $group = null) use ($last, $hash): int {
    return $last('INSERT INTO users (uuid, tenant_id, username, password_hash, role, is_super_admin, group_id) VALUES (?, ?, ?, ?, ?, ?, ?)', [Uuid::v4(), $tid, $name, $hash, $role, $super, $group]);
};
$groupA = $last("INSERT INTO ip_groups (tenant_id, name, color) VALUES (?, 'SF Clients', '#22c55e')", [$tA]);
$adminAId = $addUser($tA, 'sf-admin2', 'admin');
$operatorAId = $addUser($tA, 'sf-operator', 'operator');
$viewerAId = $addUser($tA, 'sf-viewer', 'viewer');
$clientAId = $addUser($tA, 'sf-client', 'client', 0, $groupA);
$adminBId = $addUser($tB, 'sf-admin-b', 'admin', 1);
$ok($uidA > 0 && $adminAId > 0 && $operatorAId > 0 && $viewerAId > 0 && $clientAId > 0 && $adminBId > 0, 'users created in both tenants');

$port = random_int(20000, 40000);
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '2', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$server = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $serverPipes, $root);
register_shutdown_function(static function () use ($server): void {
    if (is_resource($server)) {
        proc_terminate($server);
    }
});
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$request = static function (string $method, string $path, mixed $body = null, ?string $cookie = null) use ($base): array {
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers),
        'content' => $body === null ? null : (is_string($body) ? $body : json_encode($body)),
        'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
    ]]));
    $status = 0;
    $cookies = [];
    $location = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookies[] = $m[1];
        }
        if (preg_match('/^Location:\s*(.+)$/i', $line, $m)) {
            $location = trim($m[1]);
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp, 'cookie' => implode('; ', $cookies), 'location' => $location];
};
$login = static function (string $username) use ($request): string {
    $r = $request('POST', '/api/auth/login', ['username' => $username, 'password' => PASSWORD]);
    $cookie = $r['cookie'] ?? '';
    if ($r['status'] !== 200 || $cookie === '') {
        fwrite(STDERR, "Login failed for {$username}: {$r['status']} {$r['body']}\n");
        exit(1);
    }
    return $cookie;
};
$superCookie = $login('sf-admin');
$adminCookie = $login('sf-admin2');
$operatorCookie = $login('sf-operator');
$viewerCookie = $login('sf-viewer');
$clientCookie = $login('sf-client');
$cookieB = $login('sf-admin-b');
$sw = $request('POST', '/api/tenants/switch', ['tenant_id' => $tB], $cookieB);
$ok($sw['status'] === 200, "tenant B admin switches to tenant B ({$sw['status']})");
$cookieB = $sw['cookie'] ?: $cookieB;

// ---------------------------------------------------------------------------------------------
$step('Free counts: API arithmetic across subnet list/detail, dashboard, pools and tenants');
$mkSubnet = static function (string $cookie, string $name, string $cidr) use ($request, $ok): int {
    $r = $request('POST', '/api/subnets', ['name' => $name, 'cidr' => $cidr], $cookie);
    $ok(in_array($r['status'], [200, 201], true), "create subnet {$name} ({$r['status']}): {$r['body']}");
    return (int) ($r['json']['id'] ?? 0);
};
$subA = $mkSubnet($superCookie, 'Counts A', '192.0.2.0/29');
$poolA = $mkSubnet($superCookie, 'Pool A', 'custom:counts-pool');
$subB = $mkSubnet($cookieB, 'Counts B', '198.51.100.0/29');
$ok($subA > 0 && $poolA > 0 && $subB > 0, 'subnets and pool created');

$ipsA = $q('SELECT id, ip FROM ip_addresses WHERE tenant_id = ? AND subnet_id = ? ORDER BY ID', [$tA, $subA])->fetchAll();
$ok(count($ipsA) === 6, 'the /29 has 6 usable hosts');
foreach (['203.0.113.10', '203.0.113.11', '203.0.113.12', '203.0.113.13'] as $ip) {
    $q('INSERT INTO ip_addresses (tenant_id, subnet_id, ip) VALUES (?, ?, ?)', [$tA, $poolA, $ip]);
}
$poolIps = $q('SELECT id, ip FROM ip_addresses WHERE tenant_id = ? AND subnet_id = ? ORDER BY ip', [$tA, $poolA])->fetchAll();
$subBIps = $q('SELECT id, ip FROM ip_addresses WHERE tenant_id = ? AND subnet_id = ? ORDER BY ID', [$tB, $subB])->fetchAll();

$setIp = static function (int $id, string $status, ?string $vmid = null) use ($q): void {
    $q('UPDATE ip_addresses SET status = ?, vmid = ?, virt_orphaned_at = NULL WHERE id = ?', [$status, $vmid, $id]);
};
$setIp((int) $ipsA[0]['id'], 'in_use', '103');
$setIp((int) $ipsA[1]['id'], 'reserved');
$setIp((int) $ipsA[2]['id'], 'free', '101');
$setIp((int) $ipsA[3]['id'], 'free', '102');
$q("UPDATE ip_addresses SET status = 'free', vmid = '' WHERE id = ?", [(int) $ipsA[4]['id']]);
$q('UPDATE ip_addresses SET status = ?, vmid = NULL WHERE id = ?', ['free', (int) $ipsA[5]['id']]);
$setIp((int) $poolIps[0]['id'], 'in_use');
$setIp((int) $poolIps[1]['id'], 'reserved');
$setIp((int) $poolIps[2]['id'], 'free', '201');
$setIp((int) $poolIps[3]['id'], 'free');
$setIp((int) $subBIps[0]['id'], 'in_use');
$setIp((int) $subBIps[1]['id'], 'reserved');
$setIp((int) $subBIps[2]['id'], 'free', '301');

$wantA = ['total_ips' => 6, 'used_ips' => 1, 'reserved_ips' => 1, 'offline_ips' => 2, 'free_ips' => 2];
$wantPool = ['total_ips' => 4, 'used_ips' => 1, 'reserved_ips' => 1, 'offline_ips' => 1, 'free_ips' => 1];
$wantB = ['total_ips' => 6, 'used_ips' => 1, 'reserved_ips' => 1, 'offline_ips' => 1, 'free_ips' => 3];
$subset = static fn (array $row, array $keys): array => array_intersect_key($row, array_flip($keys));
$countKeys = array_keys($wantA);

$r = $request('GET', '/api/subnets', null, $adminCookie);
$ok($r['status'] === 200, "GET /api/subnets ({$r['status']})");
$byId = [];
foreach ($r['json'] ?? [] as $s) {
    $byId[(int) $s['id']] = $s;
}
$ok(isset($byId[$subA]) && $subset($byId[$subA], $countKeys) === $wantA, 'subnet list counts match the four states: ' . json_encode($subset($byId[$subA] ?? [], $countKeys)));
$ok(isset($byId[$poolA]) && $subset($byId[$poolA], $countKeys) === $wantPool, 'custom pool list counts: ' . json_encode($subset($byId[$poolA] ?? [], $countKeys)));
$ok(!isset($byId[$subB]), 'tenant B subnet is not in tenant A list');
foreach ([$byId[$subA] ?? [], $byId[$poolA] ?? []] as $row) {
    $ok(($row['used_ips'] ?? 0) + ($row['reserved_ips'] ?? 0) + ($row['offline_ips'] ?? 0) + ($row['free_ips'] ?? 0) === ($row['total_ips'] ?? -1), 'list totals add up: ' . json_encode($subset($row, $countKeys)));
}
$r = $request('GET', '/api/subnets/' . $subA, null, $adminCookie);
$ok($r['status'] === 200 && $subset($r['json'] ?? [], $countKeys) === $wantA, 'GET /api/subnets/{id} carries the same counts');
$r = $request('GET', '/api/subnets/' . $poolA, null, $adminCookie);
$ok($r['status'] === 200 && $subset($r['json'] ?? [], $countKeys) === $wantPool, 'GET /api/subnets/{id} on a pool carries the same counts');
$r = $request('GET', "/api/subnets/{$subA}/ips?limit=1000", null, $adminCookie);
$ok($r['status'] === 200 && ($r['json']['counts'] ?? null) === $wantA, 'subnet detail /ips counts: ' . json_encode($r['json']['counts'] ?? null));
$r = $request('GET', "/api/subnets/{$poolA}/ips?limit=1000", null, $adminCookie);
$ok($r['status'] === 200 && ($r['json']['counts'] ?? null) === $wantPool, 'pool detail /ips counts');

$r = $request('GET', '/api/dashboard', null, $adminCookie);
$dj = $r['json'] ?? [];
$ok($r['status'] === 200 && ($dj['total_ips'] ?? null) === 10 && ($dj['used_ips'] ?? null) === 2 && ($dj['reserved_ips'] ?? null) === 2
    && ($dj['offline_ips'] ?? null) === 3 && ($dj['free_ips'] ?? null) === 3,
    'dashboard totals: ' . json_encode($subset($dj, ['total_ips', 'used_ips', 'reserved_ips', 'offline_ips', 'free_ips'])));
$ok(($dj['used_ips'] ?? 0) + ($dj['reserved_ips'] ?? 0) + ($dj['offline_ips'] ?? 0) + ($dj['free_ips'] ?? 0) === ($dj['total_ips'] ?? -1), 'dashboard totals add up');
$usage = [];
foreach ($dj['subnet_usage'] ?? [] as $u) {
    $usage[$u['name']] = $u;
    $ok(($u['used'] ?? 0) + ($u['reserved'] ?? 0) + ($u['offline'] ?? -1) + ($u['free'] ?? -1) === ($u['total'] ?? -2), "dashboard subnet_usage adds up for {$u['name']}");
}
$ok(($usage['Counts A']['offline'] ?? null) === 2 && ($usage['Counts A']['free'] ?? null) === 2 && ($usage['Counts A']['total'] ?? null) === 6, 'dashboard Counts A usage: ' . json_encode($usage['Counts A'] ?? null));
$r = $request('GET', '/api/dashboard', null, $cookieB);
$db = $r['json'] ?? [];
$ok($r['status'] === 200 && ($db['total_ips'] ?? null) === 6 && ($db['free_ips'] ?? null) === 3 && ($db['offline_ips'] ?? null) === 1, 'tenant B dashboard has only its own counts: ' . json_encode($subset($db, ['total_ips', 'free_ips', 'offline_ips'])));
$r = $request('GET', '/api/dashboard/trends?days=7', null, $adminCookie);
$cur = $r['json']['current'] ?? [];
$ok($r['status'] === 200 && ($cur['used'] ?? null) === 2 && ($cur['reserved'] ?? null) === 2 && ($cur['offline'] ?? null) === 3 && ($cur['free'] ?? null) === 3, 'trends current breakdown excludes offline from free: ' . json_encode($cur));

$r = $request('GET', '/api/ips/all?status=offline&limit=200', null, $adminCookie);
$offlineIps = array_column($r['json']['ips'] ?? [], 'ip');
sort($offlineIps);
$ok($r['status'] === 200 && $offlineIps === ['192.0.2.3', '192.0.2.4', '203.0.113.12'], 'status=offline lists only guest-held free addresses: ' . json_encode($offlineIps));
$r = $request('GET', '/api/ips/all?status=free&limit=200', null, $adminCookie);
$freeIps = array_column($r['json']['ips'] ?? [], 'ip');
sort($freeIps);
$ok($r['status'] === 200 && $freeIps === ['192.0.2.5', '192.0.2.6', '203.0.113.13'], 'status=free excludes guest-held addresses: ' . json_encode($freeIps));
$r = $request('GET', "/api/subnets/{$subA}/ips?status=offline", null, $adminCookie);
$ok($r['status'] === 200 && array_column($r['json']['ips'] ?? [], 'ip') === ['192.0.2.3', '192.0.2.4'], 'subnet list status=offline');
$r = $request('GET', "/api/subnets/{$subA}/ips?status=free", null, $adminCookie);
$ok($r['status'] === 200 && array_column($r['json']['ips'] ?? [], 'ip') === ['192.0.2.5', '192.0.2.6'], 'subnet list status=free');
$ok($request('GET', '/api/subnets/' . $subB, null, $adminCookie)['status'] === 404, 'tenant A cannot read tenant B subnet');

// ---------------------------------------------------------------------------------------------
$step('Retention settings: validation, defaults, audit, isolation');
Tenant::run($tA, static function () use ($ok): void {
    $c = PingHistory::current();
    $ok($c === ['enabled' => true, 'keep_days' => 30, 'max_rows' => 0], 'defaults are enabled, 30 days, no row cap: ' . json_encode($c));
});
foreach ([[1, 1], [30, 30], ['365', 365], [3650, 3650]] as [$in, $want]) {
    $ok(PingHistory::keepDays($in) === $want, 'keep days accepts ' . json_encode($in));
}
foreach ([0, -1, 3651, 1000000, '1e9', '30.5', 30.5, '', 'abc', "30' OR 1=1", true, false, null, [], [30]] as $bad) {
    $ok(PingHistory::keepDays($bad) === null, 'keep days refuses ' . json_encode($bad));
}
foreach ([[0, 0], [5, 5], ['10000000', 10000000]] as [$in, $want]) {
    $ok(PingHistory::maxRows($in) === $want, 'max rows accepts ' . json_encode($in));
}
foreach ([-1, 10000001, '1e9', '5.5', 5.5, '', 'abc', "5' OR 1=1", true, false, null, [], [5]] as $bad) {
    $ok(PingHistory::maxRows($bad) === null, 'max rows refuses ' . json_encode($bad));
}
foreach ([[10, 10], [3600, 3600], ['60', 60]] as [$in, $want]) {
    $ok(Health::staleSeconds($in) === $want, 'stale threshold accepts ' . json_encode($in));
}
foreach ([9, 3601, '1e9', '10.5', 10.5, '', 'abc', true, false, null, [], [60]] as $bad) {
    $ok(Health::staleSeconds($bad) === null, 'stale threshold refuses ' . json_encode($bad));
}

$settings = [
    'ping_history_prune_enabled' => true,
    'ping_history_keep_days' => 14,
    'ping_history_max_rows' => 1000,
    'health_worker_stale_seconds' => 120,
    'health_ping_stale_seconds' => 90,
];
$audit0 = (int) $one("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update'", [$tA]);
$r = $request('PUT', '/api/settings', $settings, $adminCookie);
$ok($r['status'] === 200, "PUT /api/settings saves retention and thresholds ({$r['status']}): {$r['body']}");
$stored = static fn (string $k, ?int $t = null) => $one('SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$t ?? $tA, $k]);
$ok($stored('ping_history_prune_enabled') === 'true' && $stored('ping_history_keep_days') === '14' && $stored('ping_history_max_rows') === '1000'
    && $stored('health_worker_stale_seconds') === '120' && $stored('health_ping_stale_seconds') === '90', 'values saved as strings');
$ok((int) $one("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update' AND details LIKE '%ping_history_keep_days%14%'", [$tA]) === 1
    && (int) $one("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update'", [$tA]) === $audit0 + 1, 'saving settings is audited once in tenant A');
$ok($stored('ping_history_keep_days', $tB) === false && str_contains($request('GET', '/api/settings', null, $cookieB)['body'], 'ping_history_keep_days') === false, 'tenant B keeps its own defaults');
$r = $request('GET', '/api/settings', null, $adminCookie);
$ok($r['status'] === 200 && ($r['json']['ping_history_keep_days'] ?? null) === '14' && ($r['json']['ping_history_max_rows'] ?? null) === '1000', 'GET /api/settings returns the stored values');

$badBodies = [
    ['ping_history_keep_days' => 0], ['ping_history_keep_days' => -1], ['ping_history_keep_days' => 3651], ['ping_history_keep_days' => '1e9'],
    ['ping_history_keep_days' => 'abc'], ['ping_history_keep_days' => 1.5], ['ping_history_keep_days' => true], ['ping_history_keep_days' => null],
    ['ping_history_keep_days' => []], ['ping_history_keep_days' => "14; DROP TABLE ping_history"], ['ping_history_keep_days' => '14 OR 1=1'],
    ['ping_history_max_rows' => -1], ['ping_history_max_rows' => 10000001], ['ping_history_max_rows' => '1e9'], ['ping_history_max_rows' => 'x'],
    ['ping_history_max_rows' => 1.5], ['ping_history_max_rows' => true], ['ping_history_max_rows' => []],
    ['ping_history_prune_enabled' => 'yes'], ['ping_history_prune_enabled' => 1], ['ping_history_prune_enabled' => null], ['ping_history_prune_enabled' => []],
    ['health_worker_stale_seconds' => 9], ['health_worker_stale_seconds' => 3601], ['health_worker_stale_seconds' => 'x'], ['health_worker_stale_seconds' => true],
    ['health_ping_stale_seconds' => 9], ['health_ping_stale_seconds' => 3601], ['health_ping_stale_seconds' => 5.5], ['health_ping_stale_seconds' => []],
    ['ping_history_keep_days' => 7, 'ping_history_max_rows' => -5],
];
foreach ($badBodies as $bad) {
    $r = $request('PUT', '/api/settings', $bad, $adminCookie);
    $ok($r['status'] === 400 && $stored('ping_history_keep_days') === '14' && $stored('ping_history_max_rows') === '1000', 'refused with 400 and nothing saved: ' . json_encode($bad) . " ({$r['status']})");
}
$r = $request('PUT', '/api/settings', '{"ping_history_keep_days": 1e400}', $adminCookie);
$ok($r['status'] >= 400 && $r['status'] < 500, "a JSON float out of range is 4xx ({$r['status']})");
$r = $request('PUT', '/api/settings', ['ping_history_prune_enabled' => 'false'], $adminCookie);
$ok($r['status'] === 200 && $stored('ping_history_prune_enabled') === 'false', 'the automatic prune toggle can be turned off');
$request('PUT', '/api/settings', $settings, $adminCookie);

// ---------------------------------------------------------------------------------------------
$step('Retention pruning: age cutoff, max rows, ties, tenant isolation, history views');
$ipA1 = (int) $ipsA[0]['id'];
$ipA2 = (int) $ipsA[2]['id'];
$ipB1 = (int) $subBIps[0]['id'];
$fixed = time();
$addHistory = static function (int $tid, int $ipId, array $agesSeconds) use ($last, $fixed): array {
    $ids = [];
    foreach ($agesSeconds as $age) {
        $ids[] = $last('INSERT INTO ping_history (tenant_id, ip_id, latency, reachable, checked_at) VALUES (?, ?, 2, 1, ?)', [$tid, $ipId, gmdate('Y-m-d H:i:s', $fixed - $age)]);
    }
    return $ids;
};
$clearHistory = static function (?int $tid = null) use ($q): void {
    if ($tid === null) {
        $q('DELETE FROM ping_history');
    } else {
        $q('DELETE FROM ping_history WHERE tenant_id = ?', [$tid]);
    }
};
$countHistory = static fn (?int $tid = null): int => (int) ($tid === null ? $one('SELECT COUNT(*) FROM ping_history') : $one('SELECT COUNT(*) FROM ping_history WHERE tenant_id = ?', [$tid]));

$clearHistory();
$addHistory($tA, $ipA1, [31 * 86400, 30 * 86400, 29 * 86400, 86400]);
$r = Tenant::run($tA, static fn () => PingHistory::prune(30, 0, $fixed));
$ok($r['deleted'] === 1 && $r['deleted_by_age'] === 1 && $r['deleted_by_max_rows'] === 0 && $r['remaining'] === 3, 'age cutoff deletes only rows older than keep_days: ' . json_encode($r));
$ok($r['cutoff'] === gmdate('Y-m-d H:i:s', $fixed - 30 * 86400), 'cutoff is keep_days before now');
$ok((int) $one('SELECT COUNT(*) FROM ping_history WHERE checked_at = ?', [gmdate('Y-m-d H:i:s', $fixed - 30 * 86400)]) === 1, 'a row exactly at the cutoff is kept');

$clearHistory();
$addHistory($tA, $ipA1, [1 * 3600, 2 * 3600, 3 * 3600, 4 * 3600, 5 * 3600, 6 * 3600, 7 * 3600, 8 * 3600, 9 * 3600, 10 * 3600]);
$r = Tenant::run($tA, static fn () => PingHistory::prune(3650, 4, $fixed));
$ok($r['deleted'] === 6 && $r['deleted_by_max_rows'] === 6 && $r['deleted_by_age'] === 0 && $r['remaining'] === 4, 'max rows keeps the newest four and deletes the six oldest: ' . json_encode($r));
$keptAges = array_map(static fn (array $row) => (int) round(($fixed - strtotime($row['checked_at'] . ' UTC')) / 3600), $q('SELECT checked_at FROM ping_history WHERE tenant_id = ? ORDER BY checked_at DESC', [$tA])->fetchAll());
$ok($keptAges === [1, 2, 3, 4], 'kept rows are the four newest: ' . json_encode($keptAges));

$clearHistory();
$q('INSERT INTO ping_history (tenant_id, ip_id, latency, reachable, checked_at) VALUES (?, ?, 1, 1, ?), (?, ?, 2, 1, ?), (?, ?, 3, 1, ?), (?, ?, 4, 1, ?)',
    [$tA, $ipA1, gmdate('Y-m-d H:i:s', $fixed - 7200), $tA, $ipA1, gmdate('Y-m-d H:i:s', $fixed - 3600), $tA, $ipA2, gmdate('Y-m-d H:i:s', $fixed - 3600), $tA, $ipA2, gmdate('Y-m-d H:i:s', $fixed - 60)]);
$beforeIds = array_map('intval', $q('SELECT id FROM ping_history WHERE tenant_id = ? ORDER BY id', [$tA])->fetchAll(PDO::FETCH_COLUMN));
$r = Tenant::run($tA, static fn () => PingHistory::prune(3650, 3, $fixed));
$leftIds = array_map('intval', $q('SELECT id FROM ping_history WHERE tenant_id = ? ORDER BY id', [$tA])->fetchAll(PDO::FETCH_COLUMN));
$ok($r['deleted'] === 1 && $r['remaining'] === 3 && count($beforeIds) === 4 && $leftIds === array_slice($beforeIds, 1), 'ties on checked_at keep the higher ids: before ' . json_encode($beforeIds) . ' left ' . json_encode($leftIds));

$clearHistory();
$addHistory($tA, $ipA1, [3 * 86400, 2 * 86400, 400 * 86400, 86400]);
$addHistory($tB, $ipB1, [40 * 86400, 5 * 86400]);
$r = Tenant::run($tA, static fn () => PingHistory::prune(30, 2, $fixed));
$ok($r['deleted'] === 2 && $r['deleted_by_age'] === 1 && $r['deleted_by_max_rows'] === 1 && $r['remaining'] === 2, 'age then max-rows cap together: ' . json_encode($r));
$ok($countHistory($tA) === 2 && $countHistory($tB) === 2, 'pruning tenant A leaves tenant B untouched');

$targetA1 = $last('INSERT INTO ping_targets (tenant_id, ip_id, enabled) VALUES (?, ?, 1)', [$tA, $ipA1]);
$clearHistory($tA);
$addHistory($tA, $ipA1, [20 * 86400, 3600]);
$q('UPDATE ip_addresses SET status = ?, hostname = ? WHERE id = ?', ['in_use', 'ping-a', $ipA1]);
$r = $request('POST', '/api/ping/history/prune', [], $adminCookie);
$ok($r['status'] === 200 && ($r['json']['deleted'] ?? null) >= 1, "manual prune endpoint works ({$r['status']}): {$r['body']}");
$ok((int) $one("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'ping_history.prune' AND username = 'sf-admin2' AND details LIKE '%deleted_by_age%'", [$tA]) === 1, 'manual prune is audited');
$targets = $request('GET', '/api/ping/targets', null, $adminCookie);
$ok($targets['status'] === 200 && count($targets['json'] ?? []) === 1 && ($targets['json'][0]['uptime_24h'] ?? null) !== null, 'ping targets view still works after pruning');
$hist = $request('GET', '/api/ping/history/' . $ipA1 . '?hours=168', null, $adminCookie);
$ok($hist['status'] === 200 && count($hist['json'] ?? []) === 1 && ($hist['json'][0]['reachable'] ?? null) === 1, 'ping history view still works after pruning');
$ok($request('GET', '/api/ips/' . $ipA1, null, $adminCookie)['status'] === 200, 'IP detail still works after pruning');

$addHistory($tA, $ipA1, [2 * 86400]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'ping_history_keep_days', '365') ON DUPLICATE KEY UPDATE value = '365'", [$tB]);
$q("UPDATE tenant_settings SET value = 'false' WHERE tenant_id = ? AND `key` = 'ping_history_prune_enabled'", [$tA]);
[$code, $out] = $sh('bin/worker.php --once');
$ok($code === 0, "worker --once exits 0 ({$code}): " . substr(trim($out), -300));
$ok($countHistory($tA) === 2, 'the worker leaves old rows alone while automatic pruning is off');
$wh = $one("SELECT last_run_at FROM daemon_heartbeats WHERE daemon = 'worker'");
$ok(is_string($wh) && strtotime($wh . ' UTC') >= time() - 30, 'the worker records its heartbeat: ' . var_export($wh, true));
$q("UPDATE tenant_settings SET value = 'true' WHERE tenant_id = ? AND `key` = 'ping_history_prune_enabled'", [$tA]);
$request('PUT', '/api/settings', ['ping_history_keep_days' => 1, 'ping_history_max_rows' => 0], $adminCookie);
[$code, $out] = $sh('bin/worker.php --once');
$ok($code === 0, "worker --once with pruning exits 0 ({$code}): " . substr(trim($out), -300));
$ok($countHistory($tA) === 1 && (int) $one('SELECT COUNT(*) FROM ping_history WHERE tenant_id = ? AND checked_at < UTC_TIMESTAMP() - INTERVAL 1 DAY', [$tA]) === 0, 'the worker prunes rows older than the tenant keep_days when enabled');
$ok($countHistory($tB) === 2, 'the worker prune does not touch tenant B');

$q("UPDATE tenant_settings SET value = 'true' WHERE tenant_id = ? AND `key` = 'ping_monitor_enabled'", [$tA]);
[$code, $out] = $sh('bin/ping-monitor.php --once', null, ['PING_PATH' => $root . '/tests/stubs/ping']);
$ok($code === 0, "ping-monitor --once exits 0 ({$code}): " . substr(trim($out), -300));
$phb = $one("SELECT last_run_at FROM daemon_heartbeats WHERE daemon = 'ping-monitor'");
$ok(is_string($phb) && strtotime($phb . ' UTC') >= time() - 30, 'the ping monitor records its heartbeat: ' . var_export($phb, true));

// ---------------------------------------------------------------------------------------------
$step('Health: permissions, queues, nodes, deploys, stale warnings, no secrets');
$r = $request('POST', '/api/scanners', ['name' => 'edge-health', 'kind' => 'internal'], $superCookie);
$ok($r['status'] === 201 && str_starts_with((string) ($r['json']['token'] ?? ''), 'rxa_'), "scanner node created for health fixtures ({$r['status']})");
$edgeToken = (string) ($r['json']['token'] ?? '');
$edgeId = (int) ($r['json']['node']['id'] ?? 0);
$localNodeId = (int) $one("SELECT id FROM scanner_nodes WHERE tenant_id = ? AND name = 'local'", [$tA]);
$ok($edgeId > 0 && $localNodeId > 0, 'edge and local node ids found');
$q('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP(), version = ?, token_hash = ? WHERE id = ?', [NodeInfo::VERSION, hash('sha256', $edgeToken), $edgeId]);
$secret = [
    'host' => 'secret-host.example', 'user' => 'secret-user', 'url' => 'https://secret-url.example', 'error' => 'secret-error-text',
];
$jobId1 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status) VALUES (?, '192.0.2.0/29', 'quick', 'pending')", [$tA]);
$jobId2 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status) VALUES (?, '203.0.113.10', 'quick', 'running')", [$tA]);
$jobId3 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, completed_at) VALUES (?, '203.0.113.11', 'quick', 'failed', UTC_TIMESTAMP())", [$tA]);
$jobId4 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, completed_at) VALUES (?, '203.0.113.12', 'quick', 'failed', UTC_TIMESTAMP() - INTERVAL 3 DAY)", [$tA]);
$jobId5 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, completed_at) VALUES (?, '203.0.113.13', 'quick', 'completed', UTC_TIMESTAMP())", [$tA]);
$jobId6 = $last("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, completed_at) VALUES (?, '203.0.113.14', 'quick', 'completed', UTC_TIMESTAMP() - INTERVAL 3 DAY)", [$tA]);
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, status, created_at) VALUES (?, ?, ?, 'pending', UTC_TIMESTAMP() - INTERVAL 900 SECOND)", [$tA, $jobId1, $localNodeId]);
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, status, created_at) VALUES (?, ?, ?, 'running', UTC_TIMESTAMP())", [$tA, $jobId2, $localNodeId]);
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, status, completed_at) VALUES (?, ?, ?, 'failed', UTC_TIMESTAMP())", [$tA, $jobId3, $localNodeId]);
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, status, completed_at) VALUES (?, ?, ?, 'timeout', UTC_TIMESTAMP())", [$tA, $jobId5, $localNodeId]);
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, status, completed_at) VALUES (?, ?, ?, 'failed', UTC_TIMESTAMP() - INTERVAL 3 DAY)", [$tA, $jobId6, $localNodeId]);
$q("INSERT INTO scan_jobs (tenant_id, target, scan_type, status) VALUES (?, '198.51.100.0/29', 'quick', 'pending')", [$tB]);
$q("INSERT INTO scanner_deploys (tenant_id, node_id, method, host, port, username, server_url, status, created_at) VALUES (?, ?, 'password', 'hidden.example', 22, 'u', 'https://hidden.example', 'pending', UTC_TIMESTAMP() - INTERVAL 4000 SECOND)", [$tA, $edgeId]);
$q("INSERT INTO scanner_deploys (tenant_id, node_id, method, host, port, username, server_url, status, created_at) VALUES (?, ?, 'password', 'hidden.example', 22, 'u', 'https://hidden.example', 'running', UTC_TIMESTAMP())", [$tA, $edgeId]);
$q("INSERT INTO scanner_deploys (tenant_id, node_id, method, host, port, username, server_url, status, finished_at) VALUES (?, ?, 'password', 'hidden.example', 22, 'u', 'https://hidden.example', 'failed', UTC_TIMESTAMP())", [$tA, $edgeId]);
$depId = $last(
    "INSERT INTO scanner_deploys (tenant_id, node_id, method, host, port, username, server_url, status, step, progress, log, error, created_by_name, created_at, finished_at)
     VALUES (?, ?, 'password', ?, 22, ?, ?, 'completed', 'done', 100, ?, ?, 'sf-admin', UTC_TIMESTAMP(), UTC_TIMESTAMP())",
    [$tA, $edgeId, $secret['host'], $secret['user'], $secret['url'], 'secret-log-line', $secret['error']]
);

$request('PUT', '/api/settings', ['health_worker_stale_seconds' => 120, 'health_ping_stale_seconds' => 90], $adminCookie);
$q("UPDATE daemon_heartbeats SET last_run_at = UTC_TIMESTAMP() - INTERVAL 600 SECOND");
$q('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() - INTERVAL 600 SECOND WHERE id = ?', [$edgeId]);
$q('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() WHERE id = ?', [$localNodeId]);

$r = $request('GET', '/api/health', null, $adminCookie);
$h = $r['json'] ?? [];
$ok($r['status'] === 200 && ($h['status'] ?? null) === 'warning', "GET /api/health as admin answers 200 with warnings ({$r['status']})");
$ok(($h['app']['version'] ?? null) === NodeInfo::VERSION && ($h['app']['schema_version'] ?? null) === Migrator::VERSION && ($h['app']['schema_db_version'] ?? null) === Migrator::VERSION, 'app and schema versions present: ' . json_encode($h['app'] ?? null));
$ok(($h['database']['connected'] ?? null) === true && is_numeric($h['database']['latency_ms'] ?? null) && ($h['database']['size_bytes'] ?? -1) > 0 && is_string($h['database']['size_human'] ?? null), 'database connectivity and size');
$ok(is_int($h['disk']['storage_bytes'] ?? null) && $h['disk']['storage_bytes'] >= ($h['disk']['logs_bytes'] ?? 0) && is_int($h['disk']['free_bytes'] ?? null)
    && is_string($h['disk']['storage_human'] ?? null) && is_string($h['disk']['logs_human'] ?? null) && ($h['disk']['db_bytes'] ?? null) === ($h['database']['size_bytes'] ?? null), 'disk sizes of storage, logs, DB and free space');
$ok(($h['worker']['status'] ?? null) === 'stale' && ($h['worker']['stale'] ?? null) === true && ($h['worker']['last_run_at'] ?? null) !== null, 'worker heartbeat is stale with the 120 s threshold: ' . json_encode($h['worker'] ?? null));
$ok(($h['ping_monitor']['status'] ?? null) === 'stale' && ($h['ping_monitor']['stale'] ?? null) === true && ($h['ping_monitor']['enabled_for_tenant'] ?? null) === true, 'ping monitor heartbeat is stale: ' . json_encode($h['ping_monitor'] ?? null));
$scanQ = $h['queues']['scan'] ?? [];
$ok(($scanQ['pending'] ?? null) === 1 && ($scanQ['running'] ?? null) === 1 && ($scanQ['failed_24h'] ?? null) === 1 && array_key_exists('oldest_pending_at', $scanQ) && $scanQ['oldest_pending_at'] === null, 'scan queue counts: ' . json_encode($scanQ));
$agentQ = $h['queues']['agent'] ?? [];
$ok(($agentQ['pending'] ?? null) === 1 && ($agentQ['running'] ?? null) === 1 && ($agentQ['failed_24h'] ?? null) === 2 && ($agentQ['oldest_pending_at'] ?? null) !== null && ($agentQ['oldest_pending_age_seconds'] ?? 0) >= 890, 'agent queue counts and oldest pending: ' . json_encode($agentQ));
$depQ = $h['queues']['deploys'] ?? [];
$ok(($depQ['pending'] ?? null) === 1 && ($depQ['running'] ?? null) === 1 && ($depQ['failed_24h'] ?? null) === 1 && ($depQ['oldest_active_age_seconds'] ?? 0) >= 3990
    && ($depQ['last']['status'] ?? null) === 'completed' && ($depQ['last']['node_name'] ?? null) === 'edge-health', 'deploy queue counts and last deploy: ' . json_encode($depQ));
$nodes = [];
foreach ($h['nodes'] ?? [] as $n) {
    $nodes[$n['name']] = $n;
}
$ok(isset($nodes['edge-health']) && $nodes['edge-health']['online'] === false && $nodes['edge-health']['owned'] === true, 'offline node is reported offline');
$ok(isset($nodes['local']) && $nodes['local']['online'] === true && $nodes['local']['is_local'] === true && $nodes['local']['active_assignments'] === 2, 'local node online with its active assignments: ' . json_encode($nodes['local'] ?? null));
$codes = array_column($h['warnings'] ?? [], 'code');
foreach (['worker_stale', 'ping_monitor_stale', 'node_offline', 'agent_queue_stuck', 'deploy_stuck'] as $code) {
    $ok(in_array($code, $codes, true), "warning {$code} is raised: " . json_encode($codes));
}
$body = $r['body'];
foreach ([$edgeToken, hash('sha256', $edgeToken), $secret['host'], $secret['user'], $secret['url'], $secret['error'], 'secret-log-line', 'token_hash', 'deploy_credentials', 'public_addresses', 'allowed_subnets', 'last_ip', 'password'] as $forbidden) {
    $ok($forbidden !== '' && !str_contains($body, $forbidden), "health response never contains {$forbidden}");
}
$ok(!preg_match('/\b(?:rxa_[a-f0-9]{8,}|roxy_[a-f0-9]{8,})\b/', $body), 'no token-shaped string in the health response');

$rOp = $request('GET', '/api/health', null, $operatorCookie);
$ok($rOp['status'] === 200 && ($rOp['json']['app']['schema_version'] ?? null) === Migrator::VERSION, 'operator may read Health');
$ok($request('GET', '/api/health', null, $viewerCookie)['status'] === 403, 'viewer is refused Health (403)');
$ok($request('GET', '/api/health', null, $clientCookie)['status'] === 403, 'client is refused Health (403)');
$ok($request('GET', '/api/health')['status'] === 401, 'anonymous is refused Health (401)');
$rB = $request('GET', '/api/health', null, $cookieB);
$ok($rB['status'] === 200 && !str_contains($rB['body'], 'edge-health') && ($rB['json']['queues']['scan']['pending'] ?? null) === 1
    && ($rB['json']['queues']['scan']['running'] ?? null) === 0 && ($rB['json']['worker']['status'] ?? null) === 'stale', 'tenant B health has only its own nodes and queues (global daemons still shown)');
$ok($request('GET', '/api/ping/history/prune', null, $adminCookie)['status'] === 404, 'prune has no GET route');
$ok($request('POST', '/api/ping/history/prune', [], $operatorCookie)['status'] === 403, 'operator cannot prune ping history (needs settings write)');
$ok($request('POST', '/api/ping/history/prune', [], $viewerCookie)['status'] === 403, 'viewer cannot prune ping history');
$ok($request('POST', '/api/ping/history/prune', [], $clientCookie)['status'] === 403, 'client cannot prune ping history');
$ok($request('POST', '/api/ping/history/prune', [], null)['status'] === 401, 'anonymous cannot prune ping history');

// Page access checks use the same request helper without XHR headers.
$pageReq = static function (string $path, ?string $cookie) use ($base): array {
    $headers = ['Accept: text/html'];
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => 'GET', 'header' => implode("\r\n", $headers), 'ignore_errors' => true, 'timeout' => 30, 'follow_location' => 0,
    ]]));
    $status = 0;
    $location = null;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Location:\s*(.+)$/i', $line, $m)) {
            $location = trim($m[1]);
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'location' => $location];
};
$p = $pageReq('/health', $adminCookie);
$ok($p['status'] === 200 && str_contains($p['body'], 'id="health-body"') && str_contains($p['body'], '/assets/pages/health.js'), 'admin opens /health page');
$ok($pageReq('/health', $operatorCookie)['status'] === 200, 'operator opens /health page');
$ok($pageReq('/health', $viewerCookie)['status'] === 302, 'viewer /health redirects away');
$ok($pageReq('/health', $clientCookie)['status'] === 302, 'client /health redirects away');
$ok($pageReq('/health', null)['status'] === 302, 'anonymous /health redirects to login');
$ok(str_contains($pageReq('/', $adminCookie)['body'], 'href="/health"') && str_contains($pageReq('/settings', $adminCookie)['body'], 'href="/health"'), 'Health is linked from the navigation and Settings');
$ok(str_contains($pageReq('/system', $superCookie)['body'], 'href="/health"'), 'Health is linked from System settings');

$step('Health: fresh heartbeats clear the stale warnings; stale threshold changes apply');
$q("UPDATE scan_jobs SET status = 'completed', completed_at = UTC_TIMESTAMP() WHERE tenant_id = ?", [$tA]);
$q("UPDATE scan_assignments SET status = 'completed', completed_at = UTC_TIMESTAMP() WHERE tenant_id = ?", [$tA]);
$q("UPDATE scanner_deploys SET status = 'completed', finished_at = UTC_TIMESTAMP() WHERE tenant_id = ?", [$tA]);
$q('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() WHERE id IN (?, ?)', [$edgeId, $localNodeId]);
Tenant::system(static function (): void {
    DaemonHeartbeat::beat(DaemonHeartbeat::WORKER, ['pid' => 1, 'poll' => 5]);
    DaemonHeartbeat::beat(DaemonHeartbeat::PING_MONITOR, ['pid' => 2, 'pinged' => 0]);
});
$r = $request('GET', '/api/health', null, $adminCookie);
$h = $r['json'] ?? [];
$ok($r['status'] === 200 && ($h['status'] ?? null) === 'ok' && ($h['warnings'] ?? null) === [], 'fresh heartbeats and clear queues leave no warnings: ' . json_encode($h['warnings'] ?? null));
$ok(($h['worker']['status'] ?? null) === 'ok' && ($h['ping_monitor']['status'] ?? null) === 'ok', 'daemons read OK');
$q("UPDATE daemon_heartbeats SET last_run_at = UTC_TIMESTAMP() - INTERVAL 60 SECOND WHERE daemon = 'worker'");
$request('PUT', '/api/settings', ['health_worker_stale_seconds' => 30, 'health_ping_stale_seconds' => 120], $adminCookie);
$h = $request('GET', '/api/health', null, $adminCookie)['json'] ?? [];
$ok(($h['worker']['status'] ?? null) === 'stale' && in_array('worker_stale', array_column($h['warnings'] ?? [], 'code'), true), 'a 60 s old worker is stale with a 30 s threshold');
$q("UPDATE daemon_heartbeats SET last_run_at = UTC_TIMESTAMP() - INTERVAL 60 SECOND WHERE daemon = 'ping-monitor'");
$h = $request('GET', '/api/health', null, $adminCookie)['json'] ?? [];
$ok(($h['ping_monitor']['status'] ?? null) === 'ok', 'a 60 s old ping monitor is fresh with a 120 s threshold');
$request('PUT', '/api/settings', ['health_worker_stale_seconds' => 120, 'health_ping_stale_seconds' => 120], $adminCookie);
$q("UPDATE daemon_heartbeats SET last_run_at = UTC_TIMESTAMP() WHERE daemon IN ('worker', 'ping-monitor')");
$ok(($request('GET', '/api/health', null, $adminCookie)['json']['status'] ?? null) === 'ok', 'both daemons fresh again with matching thresholds');

// ---------------------------------------------------------------------------------------------
$step('Render check: counts, settings retention and Health in Chromium (desktop + phone)');
if ($noBrowser) {
    fwrite(STDOUT, "== Render check SKIPPED (--no-browser)\n");
} elseif (!is_dir($root . '/scripts/docs/node_modules/playwright')) {
    $ok(false, 'the render check needs Playwright: cd scripts/docs && npm ci && npx playwright install chromium');
} else {
    $q("UPDATE daemon_heartbeats SET last_run_at = UTC_TIMESTAMP() - INTERVAL 600 SECOND WHERE daemon = 'worker'");
    $shots = getenv('SF_SHOTS') ?: '';
    $render = proc_open(['env', 'NODE_PATH=' . $root . '/scripts/docs/node_modules', 'node', 'tests/small-finishes-render-check.mjs', $base, $adminCookie, $shots],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $renderPipes, $root);
    $renderOut = stream_get_contents($renderPipes[1]) . stream_get_contents($renderPipes[2]);
    $renderCode = proc_close($render);
    fwrite(STDOUT, preg_replace('/^/m', '   ', rtrim($renderOut)) . "\n");
    $ok($renderCode === 0, "the render check passed (exit {$renderCode})");
    $ok($stored('ping_history_keep_days') === '15' && $stored('ping_history_max_rows') === '500', 'the page saved retention settings to the database');
}

// ---------------------------------------------------------------------------------------------
if (!preg_match('/PHP (Fatal|Warning|Notice)|Uncaught/', (string) @file_get_contents("{$tmp}/app.log"))) {
    $ok(true, 'the app logged no PHP errors');
} else {
    $ok(false, 'the app logged PHP errors: ' . substr((string) @file_get_contents("{$tmp}/app.log"), 0, 1000));
}
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
