<?php

declare(strict_types=1);

/*
 * The address lifecycle on a fresh database with two tenants, TENANT_GUARD enforcing, through the
 * real app (php -S), the real worker (bin/worker.php --once) and the Virtualizor stub:
 *
 *   - reservations: end dates through the edit, bulk and import routes (tenant default, bounds,
 *     hostile values), reminders and expiry once per end date, alert or free as the tenant chose,
 *     and an address a stopped guest holds is never freed, linked or not, nor one the syncs cannot
 *     vouch for;
 *   - address requests: off by default, clients see and cancel only their own, limits, who may
 *     decide, which address is handed out, cross-tenant and hostile input;
 *   - scan schedules: a subnet's own interval, time and type over the tenant's, in the worker, the
 *     dashboard and the API.
 *
 *   scripts/check-ip-lifecycle.sh      (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/ip-lifecycle.php         (DB_* must point at a missing or empty database; the
 *                                       Virtualizor stub takes 127.0.0.1:4085)
 *
 * IL_NO_BROWSER=1 skips the render check, IL_SHOTS=<dir> keeps its screenshots.
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32)), 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Hypervisor\HeldAddresses;
use App\Scanner\AutoScan;
use App\Support\Database;
use App\Support\Reservations;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;
use App\Virtualizor\Servers as VirtualizorServers;
use App\Virtualizor\Sync as VirtualizorSync;

const PASSWORD = 'ip-lifecycle-pass-1';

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
$tmp = sys_get_temp_dir() . '/roxipam-ip-lifecycle-' . getmypid();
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
$day = static fn (int $offset): string => gmdate('Y-m-d', time() + $offset * 86400);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, two tenants, subnets, a group and users');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php il-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$in = static fn (int $t, callable $fn) => Tenant::run($t, $fn);
$insert = static fn (string $sql, array $p) => (int) ($q($sql, $p) ? $pdo->lastInsertId() : 0);
$subnet = static fn (int $t, string $cidr, string $name) => $insert('INSERT INTO subnets (tenant_id, cidr, name) VALUES (?, ?, ?)', [$t, $cidr, $name]);
$addIp = static fn (int $t, int $s, string $ip, string $status = 'free') => $insert('INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status) VALUES (?, ?, ?, ?)', [$t, $s, $ip, $status]);
$sA = $subnet($tA, '192.0.2.0/24', 'Office');
$sV = $subnet($tA, '203.0.113.0/24', 'Hosting');
$sB = $subnet($tB, '192.0.2.0/24', 'B net');
$ips = [];
for ($i = 1; $i <= 30; $i++) {
    $ips[$i] = $addIp($tA, $sA, "192.0.2.{$i}");
}
$bIp = $addIp($tB, $sB, '192.0.2.1', 'reserved');
$hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
$group = static fn (int $t, string $n) => $insert('INSERT INTO ip_groups (tenant_id, name) VALUES (?, ?)', [$t, $n]);
$user = static fn (int $t, string $n, string $role, ?int $g = null) => $insert('INSERT INTO users (uuid, tenant_id, username, password_hash, role, group_id) VALUES (?, ?, ?, ?, ?, ?)', [Uuid::v4(), $t, $n, $hash, $role, $g]);
$gA = $group($tA, 'Acme');
$gA2 = $group($tA, 'Globex');
$gB = $group($tB, 'B clients');
$user($tA, 'il-operator', 'operator');
$user($tA, 'il-viewer', 'viewer');
$cA = $user($tA, 'il-client', 'client', $gA);
$user($tA, 'il-client2', 'client', $gA2);
$user($tA, 'il-orphan', 'client');
$user($tB, 'il-b-admin', 'admin');
$cB = $user($tB, 'il-b-client', 'client', $gB);
$q("INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, 'b.example.com', 1)", [$tB]);
foreach ([$tA, $tB] as $t) {
    $in($t, static fn () => Settings::set('virtualizor_sync_interval', '0'));
}

$row = static fn (int $id) => $q('SELECT * FROM ip_addresses WHERE id = ?', [$id])->fetch();
$reserve = static fn (int $id, ?string $until) => $q("UPDATE ip_addresses SET status = 'reserved', reserved_until = ?, reservation_notice = NULL WHERE id = ?", [$until, $id]);
$set = static fn (string $k, string $v, ?int $t = null) => $in($t ?? $tA, static fn () => Settings::set($k, $v));
$tick = static fn (?int $t = null) => $in($t ?? $tA, Reservations::tick(...));
$notes = static fn (string $type = 'reservation', ?int $t = null): array => $q('SELECT title, message, severity, target_url FROM notifications WHERE tenant_id = ? AND type = ? ORDER BY id', [$t ?? $tA, $type])->fetchAll();
$clear = static function () use ($q): void {
    $q("DELETE FROM notification_groups");
    $q("DELETE FROM notifications");
};

// ---------------------------------------------------------------------------------------------
$step('The app on php -S');
$port = random_int(20000, 40000);
$base = "http://127.0.0.1:{$port}";
$envPrefix = '';
foreach ($appEnv + ['PHP_CLI_SERVER_WORKERS' => '4', 'APP_URL' => $base] as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
}
$procs[] = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']], $p1, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$cookies = [];
$http = static function (string $who, string $method, string $path, mixed $body = null) use ($base, &$cookies): array {
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if (str_starts_with($who, 'il-b-')) {
        $headers[] = 'Host: b.example.com';
    }
    if (isset($cookies[$who])) {
        $headers[] = 'Cookie: ' . $cookies[$who];
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 60, 'follow_location' => 0,
    ]]));
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookies[$who] = $m[1];
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp];
};
foreach (['il-admin', 'il-operator', 'il-viewer', 'il-client', 'il-client2', 'il-orphan', 'il-b-admin', 'il-b-client'] as $u) {
    $r = $http($u, 'POST', '/api/auth/login', ['username' => $u, 'password' => PASSWORD]);
    $ok($r['status'] === 200, "{$u} logs in ({$r['status']})") || exit(1);
}

// ---------------------------------------------------------------------------------------------
$step('Settings: defaults, bounds, hostile values');
$r = $http('il-admin', 'GET', '/api/settings');
$ok($r['status'] === 200 && !isset($r['json']['reservation_expiry_action']) && !isset($r['json']['ip_requests_enabled']), 'nothing is stored on a fresh install: the defaults are in the code');
foreach ([
    ['reservation_default_days', ['-1', 3651, '1.5', 'x', null, true, [], "1' OR 1=1"], ['0', 30]],
    ['reservation_reminder_days', [0, 91, '', []], [1, '90', '3']],
    ['reservation_reminders', ['yes', 1, null, []], ['false', true]],
    ['reservation_notify_expired', ['no', 0, []], [false, 'true']],
    ['reservation_expiry_action', ['delete', '', null, ['free']], ['free', 'alert']],
    ['ip_requests_enabled', ['on', 1, []], [true, false]],
    ['ip_request_max_pending', [0, 51, 'x', null, []], [50, '3']],
] as [$key, $bad, $good]) {
    foreach ($bad as $v) {
        $r = $http('il-admin', 'PUT', '/api/settings', [$key => $v, 'alert_subnet_threshold' => '11']);
        $ok($r['status'] === 400 && $in($tA, static fn () => Settings::get('alert_subnet_threshold')) !== '11', "{$key} refuses " . json_encode($v) . " and saves nothing ({$r['status']})");
    }
    foreach ($good as $v) {
        $r = $http('il-admin', 'PUT', '/api/settings', [$key => $v]);
        $want = is_bool($v) ? ($v ? 'true' : 'false') : (string) $v;
        $ok($r['status'] === 200 && ($r['json'][$key] ?? null) === $want, "{$key} accepts " . json_encode($v));
    }
}
$ok($http('il-viewer', 'PUT', '/api/settings', ['reservation_default_days' => 5])['status'] === 403, 'a viewer may not change them');
$ok($q("SELECT COUNT(*) FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'reservation%'", [$tB])->fetchColumn() == 0, "tenant B's settings are untouched");
$q("DELETE FROM tenant_settings WHERE `key` LIKE 'reservation%' OR `key` LIKE 'ip_request%'");

// ---------------------------------------------------------------------------------------------
$step('End dates through the edit, bulk and import routes');
$put = static fn (int $id, array $b, string $who = 'il-admin') => $http($who, 'PUT', "/api/ips/{$id}", $b);
$r = $put($ips[1], ['status' => 'reserved']);
$ok($r['status'] === 200 && $row($ips[1])['reserved_until'] === null, 'without a tenant default a new reservation has no end date');
$set('reservation_default_days', '30');
$put($ips[2], ['status' => 'reserved']);
$ok($row($ips[2])['reserved_until'] === $day(30), 'with one it ends that many days ahead');
$put($ips[1], ['hostname' => 'kept']);
$ok($row($ips[1])['reserved_until'] === null, 'editing an address that is already reserved adds no date');
$r = $put($ips[2], ['reserved_until' => $day(5)]);
$ok($r['status'] === 200 && $r['json']['reserved_until'] === $day(5), 'a date can be changed alone');
$put($ips[2], ['notes' => 'x']);
$ok($row($ips[2])['reserved_until'] === $day(5), 'and stays when it is not sent');
$put($ips[2], ['reserved_until' => null]);
$ok($row($ips[2])['reserved_until'] === null, 'null removes it');
$put($ips[3], ['status' => 'reserved', 'reserved_until' => '']);
$ok($row($ips[3])['reserved_until'] === null, 'empty on a new reservation means no end date, not the default');
foreach ([$day(-1), $day(3660), '2027-02-30', '2027-2-3', 'tomorrow', '2027-01-01 00:00:00', "2027-01-01\n", "2027-01-01' OR '1'='1", 20270101, true, [], ['2027-01-01']] as $bad) {
    $r = $put($ips[3], ['reserved_until' => $bad]);
    $ok($r['status'] === 422 && $row($ips[3])['reserved_until'] === null, 'refused with 422: ' . json_encode($bad) . " ({$r['status']})");
}
$ok($put($ips[4], ['reserved_until' => $day(5)])['status'] === 422, 'a free address takes no end date');
$ok($put($ips[4], ['status' => 'in_use', 'reserved_until' => $day(5)])['status'] === 422 && $row($ips[4])['status'] === 'free', 'nor does one being set in use');
$ok($put($ips[3], ['reserved_until' => $day(0)])['status'] === 200, 'today is allowed: the date is the last day');
$q('UPDATE ip_addresses SET reserved_until = ?, reservation_notice = ? WHERE id = ?', [$day(-2), 'expired', $ips[3]]);
$r = $put($ips[3], ['hostname' => 'late', 'reserved_until' => $day(-2)]);
$ok($r['status'] === 200 && $row($ips[3])['reservation_notice'] === 'expired', 'an unchanged date that has passed is accepted and is not announced again');
$put($ips[3], ['reserved_until' => $day(9)]);
$ok($row($ips[3])['reservation_notice'] === null, 'a new date starts over');
$put($ips[3], ['status' => 'in_use']);
$ok($row($ips[3])['reserved_until'] === null, 'leaving reserved clears the date');
$put($ips[3], ['status' => 'reserved', 'reserved_until' => $day(9)]);
$put($ips[3], ['status' => 'free']);
$ok($row($ips[3])['status'] === 'free' && $row($ips[3])['reserved_until'] === null, 'so does setting it free');

$put($ips[5], ['status' => 'reserved', 'reserved_until' => $day(7)]);
$r = $http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5], $ips[6]], 'status' => 'reserved']);
$ok($r['status'] === 200 && $row($ips[5])['reserved_until'] === $day(7) && $row($ips[6])['reserved_until'] === $day(30), 'bulk reserve keeps existing dates and gives new ones the default');
$http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5], $ips[6]], 'status' => 'reserved', 'reserved_until' => $day(2)]);
$ok($row($ips[5])['reserved_until'] === $day(2) && $row($ips[6])['reserved_until'] === $day(2), 'a bulk date applies to all');
$ok($http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5]], 'status' => 'reserved', 'reserved_until' => 'x'])['status'] === 422, 'a bad bulk date is 422');
$ok($http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5]], 'status' => 'free', 'reserved_until' => $day(2)])['status'] === 422 && $row($ips[5])['status'] === 'reserved', 'a date with another status is 422 and changes nothing');
$http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5], $ips[6]], 'status' => 'in_use']);
$ok($row($ips[5])['reserved_until'] === null && $row($ips[5])['status'] === 'in_use', 'bulk in use clears it');
$http('il-admin', 'PUT', '/api/ips/bulk', ['ids' => [$ips[5], $ips[6]], 'status' => 'free']);
$http('il-admin', 'POST', '/api/ips/import', ['subnet_id' => $sA, 'ips' => [['ip' => '192.0.2.201', 'status' => 'reserved'], ['ip' => '192.0.2.202']]]);
$got = $q("SELECT ip, reserved_until FROM ip_addresses WHERE subnet_id = ? AND ip IN ('192.0.2.201', '192.0.2.202') ORDER BY ip", [$sA])->fetchAll(PDO::FETCH_KEY_PAIR);
$ok($got === ['192.0.2.201' => $day(30), '192.0.2.202' => null], 'imported reservations get the default, others none: ' . json_encode($got));
$ok($put($bIp, ['reserved_until' => $day(3)])['status'] === 404 && $row($bIp)['reserved_until'] === null, "another tenant's address is 404");
$ok($put($ips[2], ['reserved_until' => $day(3)], 'il-viewer')['status'] === 403, 'a viewer may not set a date');
$q("UPDATE ip_addresses SET status = 'free', reserved_until = NULL WHERE tenant_id = ?", [$tA]);
$set('reservation_default_days', '0');

// ---------------------------------------------------------------------------------------------
$step('Reminders and expiry, once per end date');
$clear();
$reserve($ips[1], $day(3));
$reserve($ips[2], $day(4));
$tick();
$n = $notes();
$ok(count($n) === 1 && str_contains($n[0]['title'], '192.0.2.1 ends soon') && $n[0]['severity'] === 'warning', 'three days before the end (the default) there is one reminder: ' . json_encode($n));
$ok($row($ips[1])['reservation_notice'] === 'reminded' && $row($ips[2])['reservation_notice'] === null, 'only for the address inside the window');
$tick();
$ok(count($notes()) === 1, 'a second pass repeats nothing');
$set('reservation_reminder_days', '10');
$tick();
$ok(count($notes()) === 2, 'a longer reminder time takes in the next one');
$clear();
$set('reservation_reminders', 'false');
$reserve($ips[1], $day(1));
$tick();
$ok($notes() === [] && $row($ips[1])['reservation_notice'] === null, 'reminders can be turned off');
$set('reservation_reminders', 'true');
$reserve($ips[1], $day(0));
$tick();
$ok(str_contains($notes()[0]['title'] ?? '', 'ends soon') && $row($ips[1])['status'] === 'reserved', 'on its last day the reservation still stands');
$clear();
foreach ([1, 2, 3] as $i) {
    $reserve($ips[$i], $day(-1));
}
$tick();
$n = $notes();
$ok(count($n) === 1 && str_contains($n[0]['title'], '3 reservations in Office have ended') && str_contains($n[0]['message'], '192.0.2.3') && $n[0]['target_url'] === "/subnets/detail?id={$sA}&status=expired", 'the day after, one alert names all three of the subnet: ' . json_encode($n));
$ok($row($ips[1])['status'] === 'reserved', 'by default an ended reservation stays reserved');
$tick();
$ok(count($notes()) === 1, 'and is not announced twice');
$r = $http('il-admin', 'GET', "/api/subnets/{$sA}/ips?reservation=expired");
$ok(count($r['json']['ips'] ?? []) === 3, 'the subnet list can be narrowed to ended reservations');
$clear();
$set('reservation_notify_expired', 'false');
$reserve($ips[4], $day(-1));
$tick();
$ok($notes() === [] && $row($ips[4])['reservation_notice'] === 'expired', 'the alert can be turned off');
$ok($row($bIp)['status'] === 'reserved' && $notes('reservation', $tB) === [], 'nothing happened in tenant B');

$step('Setting ended reservations free');
$set('reservation_expiry_action', 'free');
$set('reservation_notify_expired', 'true');
$reserve($ips[5], $day(0));
$q('UPDATE ip_addresses SET reserved_until = ? WHERE id = ?', [$day(-5), $bIp]);
$tick();
$n = array_values(array_filter($notes(), static fn (array $n) => !str_contains($n['title'], 'ends soon')));
$ok(count($n) === 1 && str_contains($n[0]['title'], 'addresses freed') && $n[0]['severity'] === 'info', 'ended reservations are freed with one alert: ' . json_encode($n));
foreach ([1, 2, 3, 4] as $i) {
    $x = $row($ips[$i]);
    $ok($x['status'] === 'free' && $x['reserved_until'] === null && $x['reservation_notice'] === null, "192.0.2.{$i} is free with no date left");
}
$ok($row($ips[5])['status'] === 'reserved', 'one that ends today is not');
$ok($q('SELECT COUNT(*) FROM ip_history WHERE ip_id = ? AND old_status = ? AND new_status = ? AND changed_by = ?', [$ips[1], 'reserved', 'free', 'system'])->fetchColumn() == 1
    && $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'ip.reservation_expired'", [$tA])->fetchColumn() == 4, 'the change is in the history and the audit log');
$ok($row($bIp)['status'] === 'reserved', "tenant B's own ended reservation is untouched by A's setting");
$tick($tB);
$ok($row($bIp)['status'] === 'reserved' && count($notes('reservation', $tB)) === 1, 'B, on the default, only gets its alert');

// ---------------------------------------------------------------------------------------------
$step('A guest\'s address is never freed, stopped or not');
$vpsFile = "{$tmp}/vps.json";
file_put_contents($vpsFile, json_encode(['key-a' => [
    ['vpsid' => 501, 'hostname' => 'run.example.test', 'ips' => ['203.0.113.5']],
    ['vpsid' => 502, 'hostname' => 'stop.example.test', 'ips' => ['203.0.113.6'], 'state' => 'stopped'],
    ['vpsid' => 503, 'hostname' => 'linked.example.test', 'ips' => ['203.0.113.7'], 'state' => 'stopped'],
]]));
$procs[] = proc_open('exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' STUB_LOG=' . escapeshellarg("{$tmp}/stub.log") . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/stub.out", 'a'], 2 => ['file', "{$tmp}/stub.out", 'a']], $p2, $root);
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', 4085); $i++) {
    usleep(100_000);
}
$ok((bool) @fsockopen('127.0.0.1', 4085), 'the Virtualizor stub listens on 4085 (is another suite holding the port?)') || exit(1);
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$vIp = [];
foreach ([5, 6, 8] as $i) {
    $vIp[$i] = $addIp($tA, $sV, "203.0.113.{$i}", 'reserved');
}
$server = $in($tA, static fn () => VirtualizorServers::create('virt-lab', '127.0.0.1', 'key-a', 'x', null));
$sync = $in($tA, static fn () => VirtualizorSync::run('manual'));
$ok(($sync['servers'][0]['status'] ?? null) === 'ok', 'Virtualizor sync ok: ' . json_encode($sync['servers'][0] ?? $sync));
$vIp[7] = (int) $q("SELECT id FROM ip_addresses WHERE tenant_id = ? AND ip = '203.0.113.7'", [$tA])->fetchColumn();
$ok((string) $row($vIp[6])['vmid'] === '' && $row($vIp[7])['vmid'] === '503', 'the sync leaves the reserved address of the stopped guest unlinked (the case this guards) and links the other');
$clear();
$q("UPDATE ip_addresses SET status = 'free', reserved_until = NULL WHERE id = ?", [$ips[5]]);
foreach ($vIp as $id) {
    $reserve($id, $day(-1));
}
$tick();
$ok($row($vIp[5])['status'] === 'reserved', 'an unlinked reserved address a running guest lists stays reserved');
$ok($row($vIp[6])['status'] === 'reserved' && $row($vIp[6])['reservation_notice'] === 'kept', 'so does one a stopped guest lists');
$ok($row($vIp[7])['status'] === 'reserved' && $row($vIp[7])['vmid'] === '503', 'and one linked to a stopped guest, link included');
$ok($row($vIp[8])['status'] === 'free', 'an address no guest holds is freed in the same pass');
$kept = array_values(array_filter($notes(), static fn (array $n) => str_contains($n['title'], 'kept')));
$ok(count($kept) === 1 && $kept[0]['severity'] === 'warning' && str_contains($kept[0]['message'], '#502') && str_contains($kept[0]['message'], 'virt-lab'), 'one alert says which guest keeps them: ' . json_encode($kept));
$count = count($notes());
$tick();
$ok(count($notes()) === $count, 'and is not repeated');
$set('reservation_notify_expired', 'false');
$clear();
$reserve($vIp[6], $day(-1));
$tick();
$ok(count($notes()) === 1, 'a kept address is announced even when expiry alerts are off: it needs a person');
$set('reservation_notify_expired', 'true');

$q('UPDATE virtualizor_vps SET removed_at = UTC_TIMESTAMP() WHERE tenant_id = ? AND vpsid = ?', [$tA, '502']);
$q('UPDATE virtualizor_servers SET failing_since = UTC_TIMESTAMP() WHERE id = ?', [$server]);
$tick();
$ok($row($vIp[6])['status'] === 'reserved', 'while the server\'s sync is failing nothing is freed');
$q('UPDATE virtualizor_servers SET failing_since = NULL, last_success_at = UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE id = ?', [$server]);
$tick();
$ok($row($vIp[6])['status'] === 'reserved', 'nor when it last synced more than a day ago');
$q('UPDATE virtualizor_servers SET last_success_at = UTC_TIMESTAMP() WHERE id = ?', [$server]);
$tick();
$ok($row($vIp[6])['status'] === 'free', 'once a good sync no longer sees the guest the address is freed');

$pve = $insert("INSERT INTO virtualizor_servers (tenant_id, name, host, provider, last_success_at) VALUES (?, 'pve-lab', 'pve.example.com', 'proxmox', UTC_TIMESTAMP())", [$tA]);
$q("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, state, ipv4, ip_override) VALUES (?, ?, '101', 'by-hand', 'stopped', '[]', '[\"192.0.2.10\"]')", [$tA, $pve]);
$why = $in($tA, static fn () => HeldAddresses::reasons(['192.0.2.10', '192.0.2.11', '10.0.0.5']));
$ok(array_keys($why) === ['192.0.2.10', '10.0.0.5'] && str_contains($why['192.0.2.10'], 'by-hand'), 'addresses set by hand on a guest count, and so do ignored ranges next to a Proxmox server: ' . json_encode($why));
$ok($in($tB, static fn () => HeldAddresses::reasons(['192.0.2.10'])) === [], "tenant B is not affected by A's guests");

$dark = $insert("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, state, ipv4, ip_complete) VALUES (?, ?, '102', 'dark', 'stopped', '[]', 0)", [$tA, $pve]);
$reserve($ips[11], $day(-1));
$clear();
$tick();
$ok($row($ips[11])['status'] === 'reserved' && str_contains($notes()[0]['message'] ?? '', 'dark'), 'a stopped Proxmox guest whose addresses nobody could read keeps every reservation, after a good sync too: ' . json_encode($notes()));
$q('UPDATE virtualizor_vps SET ip_complete = 1 WHERE id = ?', [$dark]);
$ranges = $http('il-admin', 'PUT', '/api/settings/ignored-ranges', ['classes' => ['private_ipv4' => false, 'loopback' => true, 'link_local' => true, 'cgnat' => true, 'unique_local' => true], 'custom' => '']);
$tick();
$ok($ranges['status'] === 200 && $row($ips[11])['status'] === 'reserved', 'changing the ignored ranges makes it unknown again until the next sync');
$http('il-admin', 'DELETE', '/api/settings/ignored-ranges');
$q('UPDATE virtualizor_vps SET ip_complete = 1 WHERE id = ?', [$dark]);
$tick();
$ok($row($ips[11])['status'] === 'free', 'once its addresses are read and this is not one of them, it is freed');

$pools = [];
foreach (range(1, 5) as $n) {
    $pools[] = $p = $subnet($tA, "custom:held-{$n}", "Held {$n}");
    $q("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, vmid, reserved_until, reservation_notice) VALUES " . implode(', ', array_map(static fn (int $i): string => "({$tA}, {$p}, '198.51.100.{$i}', 'reserved', '900', '2020-01-01', 'kept')", range(1, 250))));
}
$last = $addIp($tA, $pools[4], '198.51.100.251', 'reserved');
$q("UPDATE ip_addresses SET reserved_until = ?, reservation_notice = 'kept' WHERE id = ?", [$day(-1), $last]);
$tick();
$ok($row($last)['status'] === 'free', '1250 addresses that stay kept do not hold up one that no guest uses any more');
$q('DELETE FROM subnets WHERE id IN (' . implode(',', $pools) . ')');

$reserve($ips[12], $day(-1));
$q('UPDATE virtualizor_servers SET last_success_at = UTC_TIMESTAMP() WHERE tenant_id = ?', [$tA]);
[$code, $out] = $sh('bin/worker.php --once');
$ok($code === 0 && $row($ips[12])['status'] === 'free', "the worker frees it on its own (exit {$code}): " . substr($out, -300));
$set('reservation_expiry_action', 'alert');

// ---------------------------------------------------------------------------------------------
$step('Address requests: off by default, then who may ask');
$q("DELETE FROM scan_jobs");
$ask = static fn (string $who, array $b = []) => $http($who, 'POST', '/api/ip-requests', $b + ['subnet_id' => $sA, 'hostname' => 'web.example.com', 'note' => 'new site']);
$ok($ask('il-client')['status'] === 403, 'off: a client cannot ask');
$ok($http('il-client', 'GET', '/api/ip-requests')['json']['enabled'] === false, 'and is told so');
$set('ip_requests_enabled', 'true');
$r = $ask('il-client');
$ok($r['status'] === 404, 'on, but the subnet is not open for requests: 404');
$r = $http('il-admin', 'PUT', "/api/subnets/{$sA}", ['client_requests' => true]);
$ok($r['status'] === 200 && (int) $r['json']['client_requests'] === 1 && $r['json']['name'] === 'Office', 'staff open it, and nothing else on it changes');
$http('il-admin', 'PUT', "/api/subnets/{$sA}", ['description' => 'd']);
$ok((int) $q('SELECT client_requests FROM subnets WHERE id = ?', [$sA])->fetchColumn() === 1, 'an edit that does not mention it leaves it open');
$ok($http('il-admin', 'PUT', "/api/subnets/{$sA}", ['client_requests' => 'yes'])['status'] === 400, 'only true or false');
$q('UPDATE subnets SET client_requests = 1 WHERE id = ?', [$sB]);
foreach (['another tenant\'s open subnet' => $sB, 'a closed one' => $sV, 'a missing one' => 999999, 'junk' => "1' OR 1=1", 'a list' => [$sA], 'nothing' => null] as $what => $sid) {
    $r = $http('il-client', 'POST', '/api/ip-requests', ['subnet_id' => $sid]);
    $ok($r['status'] === 404 && ($r['json']['error'] ?? '') === 'Subnet not found', "{$what}: the same 404 ({$r['status']} {$r['body']})");
}
$ok($ask('il-orphan')['status'] === 409, 'a client without a group cannot ask');
foreach (['il-admin', 'il-operator', 'il-viewer'] as $who) {
    $ok($ask($who)['status'] === 403, "{$who} is not a client: 403");
}
foreach (['bad host', '-x.example.com', '<b>x</b>', str_repeat('a', 300), 'x..y'] as $bad) {
    $ok($ask('il-client', ['hostname' => $bad])['status'] === 422, 'refused hostname: ' . substr($bad, 0, 20));
}
$ok($q('SELECT COUNT(*) FROM ip_requests')->fetchColumn() == 0, 'none of those left a request');

$step('Asking, limits, and seeing only your own');
$clear();
$xss = '<img src=x onerror=alert(1)>';
$r = $ask('il-client', ['note' => $xss . "\x00\x1b[31m" . str_repeat('n', 5000)]);
$first = (int) ($r['json']['id'] ?? 0);
$stored = (string) $q('SELECT note FROM ip_requests WHERE id = ?', [$first])->fetchColumn();
$ok($r['status'] === 201 && mb_strlen($stored) <= 1000 && !preg_match('/[\x00\x1b]/', $stored), 'the note is cut to 1000 characters without control characters');
$n = $notes('ip_request');
$ok(count($n) === 1 && str_contains($n[0]['title'], 'il-client') && $n[0]['target_url'] === '/ip-requests', 'staff get one alert');
$second = (int) $ask('il-client')['json']['id'];
$third = (int) $ask('il-client')['json']['id'];
$ok($ask('il-client')['status'] === 409, 'the fourth open request is over the limit of 3');
$other = (int) $ask('il-client2')['json']['id'];
$ok($other > 0, 'another client has its own limit');
$r = $http('il-client', 'GET', '/api/ip-requests');
$ok(array_column($r['json']['requests'], 'id') === [$third, $second, $first] && !array_key_exists('decided_by', $r['json']['requests'][0]), 'a client sees its own requests only');
$ok(array_column($r['json']['subnets'], 'name') === ['Office'] && array_keys($r['json']['subnets'][0]) === ['id', 'name'], 'and only the name of the open subnets of its tenant');
$ok($http('il-client', 'POST', "/api/ip-requests/{$other}/cancel")['status'] === 404, "another client's request is 404 to cancel");
$ok($http('il-client', 'POST', "/api/ip-requests/{$third}/cancel")['status'] === 200 && $http('il-client', 'POST', "/api/ip-requests/{$third}/cancel")['status'] === 409, 'its own can be cancelled, once');
for ($i = 0; $i < 30; $i++) {
    $r = $ask('il-client');
    if ($r['status'] !== 201) {
        break;
    }
    $http('il-client', 'POST', '/api/ip-requests/' . $r['json']['id'] . '/cancel');
}
$ok($r['status'] === 429 && $q('SELECT COUNT(*) FROM ip_requests WHERE user_id = ?', [$cA])->fetchColumn() == 20, 'asking and cancelling in a loop stops at 20 a day');

$step('Who may decide');
foreach (['il-client', 'il-client2', 'il-viewer', 'il-b-admin'] as $who) {
    foreach (['approve' => [], 'reject' => ['reason' => 'no']] as $verb => $b) {
        $r = $http($who, 'POST', "/api/ip-requests/{$first}/{$verb}", $b);
        $ok($r['status'] === ($who === 'il-b-admin' ? 404 : 403), "{$who} may not {$verb} ({$r['status']})");
    }
}
$q("INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) VALUES (?, 'client', 'ips', 'write', 1)", [$tA]);
$ok($http('il-client', 'POST', "/api/ip-requests/{$first}/approve", [])['status'] === 403, 'not even a client role granted ips write');
$q("DELETE FROM role_permissions WHERE tenant_id = ? AND role = 'client'", [$tA]);
$ok($http('il-viewer', 'GET', '/api/ip-requests')['status'] === 403, 'a viewer does not see the queue');
$ok($http('il-b-admin', 'GET', '/api/ip-requests')['json']['requests'] === [], "tenant B's queue is empty");
$r = $http('il-operator', 'GET', '/api/ip-requests?status=pending');
$ok($r['status'] === 200 && array_column($r['json']['requests'], 'id') === [$first, $second, $other] && $r['json']['requests'][0]['group_name'] === 'Acme', 'an operator sees the queue, oldest first');
$ok($http('il-operator', 'GET', '/api/ip-requests?status=' . urlencode("x' OR 1=1"))['status'] === 200, 'an unknown status is no filter');

$step('Approving hands out an address that is really free');
$q("UPDATE ip_addresses SET status = 'free', vmid = NULL WHERE subnet_id = ?", [$sA]);
$q("UPDATE ip_addresses SET status = 'in_use' WHERE id = ?", [$ips[1]]);
$q("UPDATE ip_addresses SET vmid = '900' WHERE id = ?", [$ips[2]]);
$q('INSERT INTO ip_group_members (tenant_id, group_id, ip_id) VALUES (?, ?, ?)', [$tA, $gA2, $ips[3]]);
$q("UPDATE virtualizor_vps SET ip_override = '[\"192.0.2.4\"]' WHERE tenant_id = ? AND vpsid = '101'", [$tA]);
$pool = $subnet($tA, 'custom:twin', 'Twin pool');
$addIp($tA, $pool, '192.0.2.5', 'in_use');
$q("UPDATE ip_addresses SET hostname = 'old-host', notes = 'staff only: rack 7' WHERE id = ?", [$ips[6]]);
foreach (['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4', '192.0.2.5', '203.0.113.8', '198.51.100.1'] as $bad) {
    $ok($http('il-operator', 'POST', "/api/ip-requests/{$first}/approve", ['ip' => $bad])['status'] === 409, "{$bad} is not available");
}
$ok($http('il-operator', 'POST', "/api/ip-requests/{$first}/approve", ['ip' => 'x'])['status'] === 422, 'junk is 422');
$ok($http('il-operator', 'POST', "/api/ip-requests/{$first}/approve", ['reserved_until' => $day(-1)])['status'] === 422, 'an end date in the past is 422');
$ok($q('SELECT status FROM ip_requests WHERE id = ?', [$first])->fetchColumn() === 'pending', 'and the request still waits');
$set('reservation_default_days', '60');
$r = $http('il-operator', 'POST', "/api/ip-requests/{$first}/approve", []);
$x = $row($ips[6]);
$ok($r['status'] === 200 && $r['json']['ip'] === '192.0.2.6', 'it takes the lowest address that is not used, linked, grouped, guest-held or used in another pool: ' . $r['body']);
$ok($x['status'] === 'reserved' && $x['hostname'] === 'web.example.com' && $x['reserved_until'] === $day(60) && str_starts_with((string) $x['notes'], '<img'), 'reserved with the request\'s hostname and note and the default end date');
$c = $http('il-client', 'GET', "/api/ips/{$ips[6]}");
$ok($c['status'] === 200 && !str_contains($c['body'], 'rack 7'), 'the client can open it and does not see the old staff note');
$ok(str_contains((string) $q("SELECT details FROM audit_log WHERE action = 'ip_request.approve' ORDER BY id DESC LIMIT 1")->fetchColumn(), 'rack 7'), 'which is kept in the audit log');
$ok($http('il-client2', 'GET', "/api/ips/{$ips[6]}")['status'] === 403, 'the other client cannot');
$ok($http('il-operator', 'POST', "/api/ip-requests/{$first}/approve", [])['status'] === 409, 'it cannot be approved twice');
$ok($http('il-client', 'POST', "/api/ip-requests/{$first}/cancel")['status'] === 409, 'nor cancelled afterwards');
$r = $http('il-operator', 'POST', "/api/ip-requests/{$second}/approve", ['ip' => '192.0.2.20', 'reserved_until' => null]);
$ok($r['status'] === 200 && $row($ips[20])['status'] === 'reserved' && $row($ips[20])['reserved_until'] === null, 'staff can pick the address and leave the end open');

$ok($http('il-operator', 'POST', "/api/ip-requests/{$other}/reject", ['reason' => "  \n "])['status'] === 422, 'rejecting needs a reason');
$set('ip_requests_enabled', 'false');
$r = $http('il-operator', 'POST', "/api/ip-requests/{$other}/reject", ['reason' => 'Use IPv6']);
$ok($r['status'] === 200, 'a waiting request can still be decided after the feature is turned off');
$c = $http('il-client2', 'GET', '/api/ip-requests');
$ok($c['json']['requests'][0]['status'] === 'rejected' && $c['json']['requests'][0]['decision_reason'] === 'Use IPv6', 'the client reads why');
$set('ip_requests_enabled', 'true');

$r = $ask('il-client2');
$q("UPDATE users SET role = 'viewer' WHERE username = 'il-client2'");
$ok($http('il-operator', 'POST', "/api/ip-requests/{$r['json']['id']}/approve", [])['status'] === 409, 'a requester who is no longer a client gets nothing');
$q("UPDATE users SET role = 'client' WHERE username = 'il-client2'");
$q("UPDATE ip_addresses SET status = 'in_use' WHERE subnet_id = ? AND status = 'free'", [$sA]);
$ok($http('il-operator', 'POST', "/api/ip-requests/{$r['json']['id']}/approve", [])['status'] === 409, 'a full subnet is a 409');

$step('Two approvals at once never share an address');
$q("UPDATE ip_addresses SET status = 'free' WHERE id IN (?, ?)", [$ips[25], $ips[26]]);
$q("DELETE FROM ip_requests WHERE user_id = ? AND status <> 'approved'", [$cA]);
$pair = [(int) $r['json']['id'], (int) $ask('il-client')['json']['id']];
$mh = curl_multi_init();
$hs = [];
foreach ($pair as $id) {
    $h = curl_init("{$base}/api/ip-requests/{$id}/approve");
    curl_setopt_array($h, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => '{}', CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIE => $cookies[$id === $pair[0] ? 'il-operator' : 'il-admin'], CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Requested-With: XMLHttpRequest']]);
    curl_multi_add_handle($mh, $h);
    $hs[] = $h;
}
do {
    curl_multi_exec($mh, $active);
    curl_multi_select($mh);
} while ($active);
$got = array_map(static fn ($h) => json_decode((string) curl_multi_getcontent($h), true)['ip'] ?? null, $hs);
sort($got);
$ok($got === ['192.0.2.25', '192.0.2.26'], 'each got its own: ' . json_encode($got));

$step('An ended request reservation takes the client\'s access back');
$set('reservation_expiry_action', 'free');
$q('INSERT INTO ip_group_members (tenant_id, group_id, ip_id) VALUES (?, ?, ?)', [$tA, $gA2, $ips[6]]);
$q('UPDATE virtualizor_servers SET last_success_at = UTC_TIMESTAMP() WHERE tenant_id = ?', [$tA]);
$q('UPDATE ip_addresses SET reserved_until = ? WHERE id = ?', [$day(-1), $ips[6]]);
$q('UPDATE users SET group_id = ? WHERE id = ?', [$gA2, $cA]);
$tick();
$q('UPDATE users SET group_id = ? WHERE id = ?', [$gA, $cA]);
$ok($row($ips[6])['status'] === 'free' && $http('il-client', 'GET', "/api/ips/{$ips[6]}")['status'] === 403, 'the address is free and the client no longer sees it');
$ok($q('SELECT group_id FROM ip_group_members WHERE ip_id = ?', [$ips[6]])->fetchAll(PDO::FETCH_COLUMN) == [$gA2], 'the group it was handed to loses it although the client had moved to another, where the membership staff made stays');

// ---------------------------------------------------------------------------------------------
$step('Moving users and subnets to another tenant takes their requests along');
[$code, $out] = $sh('bin/tenant.php create moved Moved');
$ok($code === 0, 'a third tenant: ' . trim($out));
$slug = (string) $q('SELECT slug FROM tenants WHERE id = ?', [$tA])->fetchColumn();
$tC = (int) $q("SELECT id FROM tenants WHERE slug = 'moved'")->fetchColumn();
$mv = $subnet($tA, '198.51.100.64/28', 'Mover');
$mg = $group($tA, 'Movers');
$mu = $user($tA, 'il-mover', 'client', $mg);
$req = static fn (int $u, int $s) => $insert('INSERT INTO ip_requests (tenant_id, user_id, subnet_id) VALUES (?, ?, ?)', [$tA, $u, $s]);
$together = $req($mu, $mv);
$splits = [$req($mu, $sA), $req($cA, $mv)];
file_put_contents("{$tmp}/plan.json", json_encode(['from' => $slug, 'to' => 'moved', 'steps' => [['op' => 'move-subnet', 'name' => 'Mover'], ['op' => 'move-group', 'name' => 'Movers'], ['op' => 'move-user', 'username' => 'il-mover']]]));
[$code, $out] = $sh('bin/tenant.php apply-plan ' . escapeshellarg("{$tmp}/plan.json"));
$ok($code === 0 && str_contains($out, '2 address request(s) deleted'), "the plan applies and says what it drops (exit {$code}): " . substr($out, -600));
$ok((int) $q('SELECT tenant_id FROM ip_requests WHERE id = ?', [$together])->fetchColumn() === $tC, 'a request whose user and subnet move goes with them');
$ok($q('SELECT COUNT(*) FROM ip_requests WHERE id IN (?, ?)', $splits)->fetchColumn() == 0, 'one that would span two tenants is deleted');

// ---------------------------------------------------------------------------------------------
$step('Scan schedules: what is in effect, when it is due, when it runs next');
$now = strtotime('2027-03-10 12:00:30 UTC');
$ago = static fn (float $h) => gmdate('Y-m-d H:i:s', (int) ($now - $h * 3600));
$tenant = ['auto_scan_enabled' => 'true', 'auto_scan_interval' => '6h', 'auto_scan_time' => '04:30', 'default_scan_type' => 'deep'];
$is = static function (array $sub, array $settings, ?bool $due, ?string $next, string $type, string $msg) use ($ok, $now): void {
    $s = AutoScan::schedule($sub, $settings);
    $n = AutoScan::next($sub, $s, $now);
    $ok(AutoScan::due($sub, $s, $now) === $due && ($n === null ? null : gmdate('Y-m-d H:i', $n)) === $next && $s['type'] === $type, "{$msg}: " . json_encode([$s, AutoScan::due($sub, $s, $now), $n === null ? null : gmdate('c', $n)]));
};
$is(['last_scan_at' => $ago(7)], $tenant, true, '2027-03-10 12:00', 'deep', 'inherits an overdue 6 h interval');
$is(['last_scan_at' => $ago(2)], $tenant, false, '2027-03-10 16:00', 'deep', 'inherits one not yet due');
$is(['last_scan_at' => null], $tenant, true, '2027-03-10 12:00', 'deep', 'never scanned: now');
$is(['last_scan_at' => $ago(7)], ['auto_scan_enabled' => 'false'] + $tenant, false, null, 'deep', 'tenant switch off');
$is(['last_scan_at' => $ago(7)], ['auto_scan_interval' => 'disabled'] + $tenant, false, null, 'deep', 'tenant interval disabled');
$is(['last_scan_at' => $ago(7), 'auto_scan_mode' => 'off'], $tenant, false, null, 'deep', 'subnet opted out');
$own = ['auto_scan_mode' => 'custom', 'auto_scan_interval' => '1h', 'auto_scan_time' => null, 'auto_scan_type' => 'quick'];
$is(['last_scan_at' => $ago(2)] + $own, $tenant, true, '2027-03-10 12:00', 'quick', 'own 1 h interval beats the tenant\'s 6 h');
$is(['last_scan_at' => $ago(2)] + $own, [], true, '2027-03-10 12:00', 'quick', 'and runs with automatic scans off for the tenant');
$is(['last_scan_at' => $ago(100), 'auto_scan_interval' => '168h'] + $own, $tenant, false, '2027-03-13 08:00', 'quick', 'weekly');
$is(['last_scan_at' => $ago(30), 'auto_scan_interval' => '24h', 'auto_scan_time' => '12:00'] + $own, $tenant, true, '2027-03-10 12:00', 'quick', 'daily, in its minute');
$is(['last_scan_at' => $ago(30), 'auto_scan_interval' => '24h', 'auto_scan_time' => '11:59'] + $own, $tenant, false, '2027-03-11 11:59', 'quick', 'daily, past its minute');
$is(['last_scan_at' => $ago(30), 'auto_scan_interval' => '24h'] + $own, $tenant, false, '2027-03-11 04:30', 'quick', 'daily without a time of its own uses the tenant\'s');
$is(['last_scan_at' => $ago(1), 'auto_scan_interval' => '24h', 'auto_scan_time' => '12:00'] + $own, $tenant, false, '2027-03-11 12:00', 'quick', 'daily, scanned an hour ago');
$is(['last_scan_at' => $ago(2), 'auto_scan_type' => 'standard'], $tenant, false, '2027-03-10 16:00', 'standard', 'a type of its own on the tenant\'s schedule');
$is(['last_scan_at' => $ago(2)], ['auto_scan_enabled' => 'true', 'auto_scan_interval' => '1h'], true, '2027-03-10 12:00', 'quick', 'no type anywhere: quick, as before');

$step('Schedules through the API');
$sched = static fn (array $b, string $who = 'il-admin', ?int $s = null) => $http($who, 'PUT', '/api/subnets/' . ($s ?? $sA) . '/schedule', $b);
foreach ([[], ['mode' => 'x'], ['mode' => ['custom']], ['mode' => 'custom'], ['mode' => 'custom', 'interval' => '2h'], ['mode' => 'custom', 'interval' => ['1h']], ['mode' => 'custom', 'interval' => 'disabled'],
    ['mode' => 'custom', 'interval' => '24h', 'time' => '24:00'], ['mode' => 'custom', 'interval' => '24h', 'time' => "03:00\n"], ['mode' => 'custom', 'interval' => '24h', 'time' => 300], ['mode' => 'inherit', 'type' => 'custom'], ['mode' => 'inherit', 'type' => ['deep']], ['mode' => 'inherit', 'type' => "quick' OR 1=1"]] as $bad) {
    $r = $sched($bad);
    $ok($r['status'] === 422 && $q('SELECT auto_scan_mode FROM subnets WHERE id = ?', [$sA])->fetchColumn() === 'inherit', 'refused with 422: ' . json_encode($bad) . " ({$r['status']})");
}
$ok($sched(['mode' => 'off'], 'il-viewer')['status'] === 403 && $sched(['mode' => 'off'], 'il-client')['status'] === 403, 'viewers and clients may not');
$ok($sched(['mode' => 'off'], 'il-admin', $sB)['status'] === 404 && $q('SELECT auto_scan_mode FROM subnets WHERE id = ?', [$sB])->fetchColumn() === 'inherit', "another tenant's subnet is 404");
$r = $sched(['mode' => 'custom', 'interval' => '24h', 'time' => '05:15', 'type' => 'quick']);
$ok($r['status'] === 200 && $r['json']['auto_scan']['enabled'] === true && $r['json']['auto_scan']['time'] === '05:15' && $r['json']['auto_scan']['type'] === 'quick', 'saved: ' . $r['body']);
$http('il-admin', 'PUT', "/api/subnets/{$sA}/auto-scan", ['nodes' => [], 'include_external' => false]);
$list = array_column($http('il-admin', 'GET', '/api/subnets')['json'], null, 'id');
$ok($list[$sA]['auto_scan']['time'] === '05:15' && $list[$sA]['auto_scan_mode'] === 'custom' && $list[$sV]['auto_scan']['enabled'] === false, 'the subnet list shows it, saving the scan nodes keeps it, and other subnets still follow Settings');
$ok($http('il-admin', 'GET', "/api/subnets/{$sA}/scanning")['json']['subnet']['auto_scan']['time'] === '05:15', 'so does the subnet page');
$q('UPDATE subnets SET last_scan_at = UTC_TIMESTAMP() WHERE tenant_id = ?', [$tA]);
$next = $http('il-admin', 'GET', '/api/dashboard')['json']['next_scan_at'] ?? null;
$ok($next !== null && gmdate('H:i', strtotime($next)) === '05:15', 'the dashboard\'s next scan is this one: ' . json_encode($next));

$step('The worker follows them');
$q("DELETE FROM scan_jobs");
$sOff = $subnet($tA, '198.51.100.0/30', 'Never');
$sOwn = $subnet($tA, '198.51.100.4/30', 'Hourly quick');
$sTenant = $subnet($tA, '198.51.100.8/30', 'Follows');
$sTyped = $subnet($tA, '198.51.100.12/30', 'Typed');
$sched(['mode' => 'off'], 'il-admin', $sOff);
$sched(['mode' => 'custom', 'interval' => '1h', 'type' => 'quick'], 'il-admin', $sOwn);
$sched(['mode' => 'inherit', 'type' => 'deep'], 'il-admin', $sTyped);
$q('UPDATE subnets SET last_scan_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE id IN (?, ?, ?, ?)', [$sOff, $sOwn, $sTenant, $sTyped]);
$q("INSERT INTO settings (`key`, value) VALUES ('max_concurrent_scans', '1') ON DUPLICATE KEY UPDATE value = '1'");
$blocker = $insert("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, started_at, multi_node) VALUES (?, '198.51.100.200', 'quick', 'running', UTC_TIMESTAMP(), 0)", [$tA]);
$q('UPDATE scanner_nodes SET enabled = 1');
$jobs = static fn (): array => $q("SELECT target, scan_type FROM scan_jobs WHERE target LIKE '198.51.100.%/30' ORDER BY target")->fetchAll(PDO::FETCH_KEY_PAIR);
$worker = static function () use ($sh): void {
    $sh('bin/worker.php --once');
};
putenv('NMAP_PATH=/bin/false');
$appEnv['NMAP_PATH'] = '/bin/false';
$worker();
$ok($jobs() === ['198.51.100.4/30' => 'quick'], 'with the tenant switch off only the subnet with its own schedule is scanned, with its own type: ' . json_encode($jobs()));
$q('DELETE FROM scan_jobs');
$q('UPDATE subnets SET last_scan_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE id IN (?, ?, ?, ?)', [$sOff, $sOwn, $sTenant, $sTyped]);
$set('auto_scan_enabled', 'true');
$set('auto_scan_interval', '1h');
$set('default_scan_type', 'standard');
$worker();
$ok($jobs() === ['198.51.100.12/30' => 'deep', '198.51.100.4/30' => 'quick', '198.51.100.8/30' => 'standard'], 'with it on the others follow Settings, with their own type where set, and the opted-out subnet is never scanned: ' . json_encode($jobs()));
$set('auto_scan_enabled', 'false');

// ---------------------------------------------------------------------------------------------
if (getenv('IL_NO_BROWSER') === '1') {
    fwrite(STDOUT, "== Render check SKIPPED (IL_NO_BROWSER=1)\n");
} elseif (!is_dir($root . '/scripts/docs/node_modules/playwright')) {
    $ok(false, 'the render check needs Playwright: cd scripts/docs && npm ci && npx playwright install chromium (or IL_NO_BROWSER=1 to skip it)');
} else {
    $step('Render check in Chromium (tests/ip-lifecycle-render-check.mjs)');
    $q("UPDATE ip_addresses SET status = 'free', reserved_until = NULL WHERE subnet_id = ?", [$sA]);
    $q('DELETE FROM ip_group_members');
    $q('DELETE FROM ip_requests');
    $reserve($ips[8], $day(-2));
    $reserve($ips[9], $day(12));
    $q('INSERT INTO ip_requests (tenant_id, user_id, subnet_id, hostname, note) VALUES (?, ?, ?, ?, ?)', [$tA, $cA, $sA, 'xss.example.com', '<img src=x onerror="window.__xss=1">']);
    $render = proc_open(['env', 'NODE_PATH=' . $root . '/scripts/docs/node_modules', 'node', 'tests/ip-lifecycle-render-check.mjs', $base, (string) $cookies['il-admin'], (string) $cookies['il-client'], (string) $sA, getenv('IL_SHOTS') ?: ''],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $renderPipes, $root);
    $renderOut = stream_get_contents($renderPipes[1]) . stream_get_contents($renderPipes[2]);
    $renderCode = proc_close($render);
    fwrite(STDOUT, preg_replace('/^/m', '   ', rtrim($renderOut)) . "\n");
    $ok($renderCode === 0, "the render check passed (exit {$renderCode})");
}

$log = (string) file_get_contents("{$tmp}/app.log");
$ok(!preg_match('/TenantScopeError|PHP (Fatal|Warning|Notice|Deprecated)|SQLSTATE/', $log), 'no PHP or SQL error in the app log: ' . substr((string) (preg_match('/.*(?:TenantScopeError|PHP (?:Fatal|Warning|Notice|Deprecated)|SQLSTATE).*/', $log, $m) ? $m[0] : ''), 0, 400));
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
