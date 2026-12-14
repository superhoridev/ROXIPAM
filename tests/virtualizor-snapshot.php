<?php

declare(strict_types=1);

/*
 * Virtualizor behaviour snapshot: drives one checkout of ROXIPAM through a fixed Virtualizor
 * scenario against tests/stubs/virtualizor-api.php on a fresh database and prints a normalised
 * JSON snapshot of everything Virtualizor touches (API answers, VPS records, IP rows and their
 * history, audit entries, notifications, worker log lines). Run it against two checkouts and diff
 * the output to prove a change leaves Virtualizor behaving exactly the same:
 *
 *   php tests/virtualizor-snapshot.php --root=/path/to/old-checkout > old.json
 *   php tests/virtualizor-snapshot.php --root=.                     > new.json
 *   diff old.json new.json
 *
 * Scenario: two servers added in the UI; sync (adds, links, power state); the stub then drops a
 * VPS, moves an IP between VPS and removes an IP; sync (orphans, relink); resolve one orphan as
 * free and one as unlink; a failing server (wrong key); a scheduled sync from bin/worker.php --once.
 * Ids and timestamps are normalised, and the database dumps leave out the columns schema version
 * 5 added (V5_COLUMNS) and the env_slot column version 6 dropped, so checkouts of versions 4 to 6
 * compare. TLS verification is turned off both ways, the virtualizor_verify_tls system setting and
 * the environment variable releases before version 6 read. DB_* must point at a MariaDB the script may create and drop
 * a scratch database in; it needs a free 127.0.0.1:4085 for the stub.
 *
 * The fields schema version 7 added (power_enabled, console_enabled, notes, stats_cache,
 * stats_at in the rows; power_enabled, console_enabled, tags and has_notes in the answers) are
 * left out too, so a v6 checkout compares. With --features the snapshot ends with a "features"
 * section that drives the version 7 endpoints (switches, detail, power, console, notes, tags);
 * compare that part only between checkouts that both have it.
 */

/** Keys schema version 7 added; left out of the snapshot so a v6 checkout compares. */
const V7_KEYS = ['power_enabled', 'console_enabled', 'notes', 'stats_cache', 'stats_at', 'tags', 'has_notes'];

/** Columns schema version 5 added for Proxmox; left out of the DB dumps so a v4 checkout compares. */
const V5_COLUMNS = ['provider', 'api_port', 'token_name', 'verify_tls', 'node', 'tags', 'pool', 'ip_source', 'ip_override'];

$self = dirname(__DIR__);
$root = $self;
$features = in_array('--features', $argv, true);
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--root=')) {
        $root = realpath(substr($arg, 7)) ?: substr($arg, 7);
    }
}
$env = static fn (string $k, string $d = '') => ($v = getenv($k)) === false || $v === '' ? $d : $v;
$db = 'roxipam_virt_snapshot_' . bin2hex(random_bytes(3));
$dsn = sprintf('mysql:host=%s;port=%s;charset=utf8mb4', $env('DB_HOST', '127.0.0.1'), $env('DB_PORT', '3306'));
$pdo = new PDO($dsn, $env('DB_USERNAME', 'root'), $env('DB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->exec("CREATE DATABASE `{$db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
$q = static function (string $sql, array $p = []) use ($pdo, $db): PDOStatement {
    $pdo->exec("USE `{$db}`");
    $st = $pdo->prepare($sql);
    $st->execute($p);
    return $st;
};
$tmp = sys_get_temp_dir() . '/virt-snap-' . getmypid();
@mkdir($tmp);
$vpsFile = "{$tmp}/vps.json";
$appEnv = [
    'DB_DATABASE' => $db, 'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)),
    'VIRTUALIZOR_VERIFY_TLS' => 'false', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true',
];
$prefix = '';
foreach ($appEnv as $k => $v) {
    $prefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$run = static function (string $cmd, string $stdin = '') use ($root, $prefix): string {
    $p = proc_open('env ' . $prefix . escapeshellarg(PHP_BINARY) . ' ' . $cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    proc_close($p);
    return $out;
};
$procs = [];
register_shutdown_function(static function () use (&$procs, $pdo, $db, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    $pdo->exec("DROP DATABASE IF EXISTS `{$db}`");
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});

$run('database/migrate.php');
$run('bin/create-admin.php snap-admin', "snapshot-pass-1\n");
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$tid = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$q("INSERT INTO subnets (tenant_id, cidr, name) VALUES (?, '10.0.0.0/24', 'LAN')", [$tid]);
$subnet = (int) $q('SELECT LAST_INSERT_ID()')->fetchColumn();
foreach ([['10.0.0.1', 'free'], ['10.0.0.2', 'in_use'], ['10.0.0.9', 'reserved']] as [$ip, $st]) {
    $q("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname) VALUES (?, ?, ?, ?, '')", [$tid, $subnet, $ip, $st]);
}
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'virtualizor_sync_interval', '0') ON DUPLICATE KEY UPDATE value = '0'", [$tid]);

$list = static fn (array $vps) => file_put_contents($vpsFile, json_encode($vps));
$list([
    'key-env' => [
        ['vpsid' => 101, 'hostname' => 'web1.example.test', 'ips' => ['10.0.0.1', '10.0.0.3', '2001:db8::1'], 'os_name' => 'ubuntu-22.04-x86_64'],
        ['vpsid' => 102, 'hostname' => 'db1.example.test', 'ips' => ['10.0.0.2', '10.0.0.9'], 'state' => 'stopped', 'os_name' => 'debian-12'],
        ['vpsid' => 103, 'hostname' => 'gone.example.test', 'ips' => ['10.0.0.4', '203.0.113.5'], 'state' => 'suspended'],
    ],
    'key-ui' => [
        ['vpsid' => 201, 'hostname' => 'app1.example.test', 'ips' => ['10.0.0.5'], 'os_name' => 'almalinux-9'],
    ],
]);
$procs[] = proc_open(
    'exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($self . '/tests/stubs/virtualizor-api.php') . ' --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/stub.log", 'a'], 2 => ['file', "{$tmp}/stub.log", 'a']],
    $p1
);
$port = random_int(20000, 40000);
$procs[] = proc_open(
    'exec env ' . $prefix . 'PHP_CLI_SERVER_WORKERS=2 ' . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']],
    $p2,
    $root
);
for ($i = 0; $i < 50 && (!@fsockopen('127.0.0.1', $port) || !@fsockopen('127.0.0.1', 4085)); $i++) {
    usleep(100_000);
}
$cookie = null;
$http = static function (string $method, string $path, ?array $body = null) use ($port, &$cookie): array {
    $h = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie) {
        $h[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $h[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents("http://127.0.0.1:{$port}{$path}", false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $h), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 60,
    ]]));
    $status = 0;
    foreach ($http_response_header ?? [] as $l) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $l, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $l, $m)) {
            $cookie = $m[1];
        }
    }
    return ['status' => $status, 'body' => json_decode((string) $resp, true) ?? (string) $resp];
};

$snap = [];
$http('POST', '/api/auth/login', ['username' => 'snap-admin', 'password' => 'snapshot-pass-1']);
$snap['create_env'] = $http('POST', '/api/virtualizor/servers', ['name' => 'Virt-Env', 'host' => 'localhost', 'key' => 'key-env', 'pass' => 'x']);
$snap['create_ui'] = $http('POST', '/api/virtualizor/servers', ['name' => 'Virt-UI', 'host' => '127.0.0.1', 'key' => 'key-ui', 'pass' => 'x']);
$snap['create_dup'] = $http('POST', '/api/virtualizor/servers', ['name' => 'Virt-UI', 'host' => '127.0.0.1', 'key' => 'key-ui', 'pass' => 'x']);
$snap['test_draft'] = $http('POST', '/api/virtualizor/servers/test', ['name' => 'Probe', 'host' => '127.0.0.1', 'key' => 'key-ui', 'pass' => 'x']);
$snap['sync1'] = $http('POST', '/api/virtualizor/sync');
$state = static function () use ($q, $http): array {
    $ips = $q('SELECT id FROM ip_addresses ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
    $out = [
        'servers' => $http('GET', '/api/virtualizor/servers'),
        'vps' => $http('GET', '/api/virtualizor/vps'),
        'synced' => $http('GET', '/api/virtualizor/synced'),
        'status' => $http('GET', '/api/virtualizor/status'),
    ];
    foreach ($ips as $id) {
        $out["ip_{$id}"] = $http('GET', "/api/virtualizor/ips/{$id}");
    }
    $v4 = static fn (array $rows) => array_map(static fn (array $r) => array_diff_key($r, array_flip([...V5_COLUMNS, 'env_slot'])), $rows);
    $out['db_vps'] = $v4($q('SELECT * FROM virtualizor_vps ORDER BY server_id, vpsid')->fetchAll());
    $out['db_servers'] = $v4($q('SELECT * FROM virtualizor_servers ORDER BY id')->fetchAll());
    $out['db_ips'] = $q('SELECT * FROM ip_addresses ORDER BY id')->fetchAll();
    return $out;
};
$snap['after_sync1'] = $state();
$list([
    'key-env' => [
        ['vpsid' => 101, 'hostname' => 'web1.example.test', 'ips' => ['10.0.0.1', '10.0.0.2'], 'os_name' => 'ubuntu-22.04-x86_64'],
        ['vpsid' => 102, 'hostname' => 'db1.example.test', 'ips' => ['10.0.0.9'], 'os_name' => 'debian-12'],
    ],
    'key-ui' => [
        ['vpsid' => 201, 'hostname' => 'app1.example.test', 'ips' => ['10.0.0.5', '10.0.0.6'], 'os_name' => 'almalinux-9'],
    ],
]);
$snap['sync2'] = $http('POST', '/api/virtualizor/sync');
$snap['after_sync2'] = $state();
$orphans = $q('SELECT id FROM ip_addresses WHERE virt_orphaned_at IS NOT NULL ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
$snap['resolve_free'] = isset($orphans[0]) ? $http('POST', "/api/virtualizor/orphans/{$orphans[0]}", ['action' => 'free']) : null;
$snap['resolve_unlink'] = isset($orphans[1]) ? $http('POST', "/api/virtualizor/orphans/{$orphans[1]}", ['action' => 'unlink']) : null;
$snap['resolve_again'] = isset($orphans[0]) ? $http('POST', "/api/virtualizor/orphans/{$orphans[0]}", ['action' => 'free']) : null;
$uiId = (int) $q("SELECT id FROM virtualizor_servers WHERE name = 'Virt-UI'")->fetchColumn();
$snap['edit_rename'] = $http('PUT', "/api/virtualizor/servers/{$uiId}", ['name' => 'Virt-UI-2', 'host' => '127.0.0.1']);
$snap['edit_badkey'] = $http('PUT', "/api/virtualizor/servers/{$uiId}", ['name' => 'Virt-UI-2', 'host' => '127.0.0.1', 'key' => 'wrong', 'pass' => 'x']);
$snap['sync3_failing'] = $http('POST', '/api/virtualizor/sync');
$snap['test_server'] = $http('POST', "/api/virtualizor/test/{$uiId}");
$snap['settings'] = $http('PUT', '/api/virtualizor/settings', ['interval' => 5, 'stale_policy' => 'orphan']);
$q("DELETE FROM tenant_settings WHERE `key` = 'virtualizor_sync_started_at'");
$worker = $run('bin/worker.php --once');
$snap['worker'] = array_values(array_filter(explode("\n", $worker), static fn ($l) => str_contains($l, 'Virtualizor')));
$snap['after_worker'] = $state();
$snap['delete'] = $http('DELETE', "/api/virtualizor/servers/{$uiId}");
$snap['after_delete'] = $state();
$snap['history'] = $q('SELECT ip_id, old_status, new_status, old_os, new_os, changed_by, details FROM ip_history ORDER BY id')->fetchAll();
$snap['audit'] = $q("SELECT action, target, details FROM audit_log WHERE action LIKE 'virtualizor%' ORDER BY id")->fetchAll();
$snap['notifications'] = $q('SELECT type, title, message, severity, target_url, group_key, subject, state FROM notifications ORDER BY id')->fetchAll();

$strip = static function (mixed $v) use (&$strip): mixed {
    if (!is_array($v)) {
        return $v;
    }
    $out = [];
    foreach ($v as $k => $x) {
        if (!is_string($k) || !in_array($k, V7_KEYS, true)) {
            $out[$k] = $strip($x);
        }
    }
    return $out;
};
$snap = $strip($snap);
foreach ($snap['audit'] as &$a) {
    $d = json_decode((string) $a['details'], true);
    if (is_array($d) && (array_key_exists('power_enabled', $d) || array_key_exists('console_enabled', $d))) {
        unset($d['power_enabled'], $d['console_enabled']);
        $a['details'] = json_encode($d, JSON_UNESCAPED_SLASHES);
    }
}
unset($a);

if ($features) {
    $envId = (int) $q("SELECT id FROM virtualizor_servers WHERE name = 'Virt-Env'")->fetchColumn();
    $vps = static fn (string $id) => (int) $q('SELECT id FROM virtualizor_vps WHERE server_id = ? AND vpsid = ?', [$envId, $id])->fetchColumn();
    $f = [];
    $f['servers_default'] = array_map(static fn ($s) => array_intersect_key($s, array_flip(['name', 'power_enabled', 'console_enabled'])), $http('GET', '/api/virtualizor/servers')['body']['servers'] ?? []);
    $f['power_off'] = $http('POST', '/api/virtualizor/guests/' . $vps('102') . '/power', ['action' => 'start']);
    $f['console_off'] = $http('POST', '/api/virtualizor/guests/' . $vps('102') . '/console');
    $f['enable'] = $http('PUT', "/api/virtualizor/servers/{$envId}", ['name' => 'Virt-Env', 'host' => 'localhost', 'power_enabled' => true, 'console_enabled' => true]);
    $detail = $http('GET', '/api/virtualizor/guests/' . $vps('101') . '/detail');
    $d = $detail['body']['stats'] ?? [];
    $f['detail'] = ['status' => $detail['status'], 'source' => $d['source'] ?? null, 'state' => $d['state'] ?? null, 'cpu' => $d['cpu'] ?? null, 'ram' => $d['ram'] ?? null,
        'disk' => $d['disk'] ?? null, 'net' => $d['net'] ?? null, 'history_points' => count($d['history']['points'] ?? []), 'unavailable' => $d['unavailable'] ?? null,
        'controls' => $detail['body']['controls'] ?? null, 'guest' => $detail['body']['guest'] ?? null];
    $f['power_start_102'] = $http('POST', '/api/virtualizor/guests/' . $vps('102') . '/power', ['action' => 'start']);
    $f['state_102'] = $q('SELECT state FROM virtualizor_vps WHERE id = ?', [$vps('102')])->fetchColumn();
    $f['console'] = $http('POST', '/api/virtualizor/guests/' . $vps('101') . '/console');
    $f['notes'] = $http('PUT', '/api/virtualizor/guests/' . $vps('101') . '/notes', ['notes' => "Primary web <b>node</b>\nIt's in rack 4"]);
    $f['tags'] = $http('PUT', '/api/virtualizor/guests/' . $vps('101') . '/tags', ['tags' => ['web', 'prod']]);
    $f['bad_tags'] = $http('PUT', '/api/virtualizor/guests/' . $vps('101') . '/tags', ['tags' => ['no spaces allowed']]);
    $f['list_row'] = array_values(array_filter($http('GET', '/api/virtualizor/vps')['body']['vps'] ?? [], static fn ($v) => $v['vpsid'] === '101'));
    $f['audit'] = $q("SELECT action, target, details FROM audit_log WHERE action LIKE 'virtualizor.vps.%' OR (action = 'virtualizor.server.update' AND details LIKE '%power_enabled%') ORDER BY id")->fetchAll();
    $snap['features'] = $f;
}

$json = json_encode($snap, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
$json = (string) preg_replace('/\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(\+00:00|Z)?/', '<time>', $json);
$json = (string) preg_replace('/"(v1:)[A-Za-z0-9+\/=]+"/', '"$1<sealed>"', $json);
$json = (string) preg_replace('/child pid \d+/', 'child pid <pid>', $json);
$json = (string) preg_replace('/"(last_sync|lastSync|finished_at|fetched_at)": "[^"]*"/', '"$1": "<time>"', $json);
echo $json, "\n";
