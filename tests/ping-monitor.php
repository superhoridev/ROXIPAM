<?php

declare(strict_types=1);

/*
 * The ping monitor's interval and schedule (App\Scanner\PingMonitor, bin/ping-monitor.php) on a
 * fresh database with two tenants, TENANT_GUARD enforcing:
 *
 *   - against a fake clock and a fake probe, in process, through the real queries and the real
 *     PingRecorder: a target is pinged on first sight, skipped until its tenant's interval has
 *     passed since it was last pinged, then pinged again; a late tick moves the next due time to
 *     when the ping really ran; two tenants with different intervals each keep their own schedule;
 *     a setting changed between ticks applies on the next tick; 70 due targets of one tenant do not
 *     hold back another tenant's due target; a disabled tenant drops out; a tick never prunes ping
 *     history (retention is the worker's App\Scanner\PingHistory, covered by tests/small-finishes.php);
 *     the daemon never sleeps past the next due target or longer than 5 s;
 *   - the setting through the real app (php -S): round trip, bounds, hostile values are 400, the
 *     change is audited, and saving it alone pings nothing and raises nothing; down / repeat / up
 *     through the scheduler raise exactly what they raised before;
 *   - the real daemon (bin/ping-monitor.php with tests/stubs/ping) for about 25 s of wall clock: one
 *     tenant at 10 s, the other at 3600 s switched to 10 s while it runs (no restart), then SIGTERM.
 *
 *   scripts/check-ping-monitor.sh        (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/ping-monitor.php           (DB_* must point at a missing or empty database)
 *   php tests/ping-monitor.php --no-live (skip the 25 s wall-clock daemon run)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => base64_encode(random_bytes(32))];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Scanner\PingMonitor;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;

const PASSWORD = 'ping-monitor-pass-1';

$live = !in_array('--no-live', array_slice($argv, 1), true);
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
$tmp = sys_get_temp_dir() . '/roxipam-ping-monitor-' . getmypid();
@mkdir($tmp);
register_shutdown_function(static function () use ($tmp): void {
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (tenant A), tenant B, TEST-NET addresses with ping targets');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
$ok(Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION, 'fresh install is schema version ' . Migrator::VERSION . ' (no schema change for the interval)');
$ok((int) $q("SELECT COUNT(*) FROM settings WHERE `key` = 'ping_monitor_interval'")->fetchColumn() === 0, 'a fresh install seeds no install-wide ping interval');
[$code, $out] = $sh('bin/create-admin.php pm-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$ok(Tenant::run($tA, static fn () => Settings::get(PingMonitor::SETTING)) === null && Tenant::run($tA, PingMonitor::current(...)) === 30, 'no interval row is stored; the interval reads 30 s, the old fixed round');
$q("INSERT INTO settings (`key`, value) VALUES ('ping_monitor_interval', '60')");
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && Tenant::run($tA, static fn () => Settings::get(PingMonitor::SETTING)) === null && Tenant::run($tB, static fn () => Settings::get(PingMonitor::SETTING)) === null,
    'an old install-wide row (60, as an upgraded install has) is not moved into any tenant by a re-run of migrate.php: both still run at 30 s');
Tenant::run($tA, static fn () => Settings::set(PingMonitor::SETTING, '45'));
$q("UPDATE settings SET value = '7' WHERE `key` = 'ping_monitor_interval'");
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && Tenant::run($tA, static fn () => Settings::get(PingMonitor::SETTING)) === '45', 'nor does it overwrite an interval a tenant saved');
$ok((string) $q("SELECT value FROM settings WHERE `key` = 'ping_monitor_interval'")->fetchColumn() === '7', 'the old row stays where it was, inert');
Tenant::run($tA, static fn () => Settings::delete(PingMonitor::SETTING));

$subnet = static fn (int $t, string $cidr) => (int) Tenant::run($t, static fn () => Database::run('INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, ?, ?)', [$cidr, 'TEST ' . $cidr])->lastInsertRowid);
$target = static function (int $t, int $subnetId, string $ip): int {
    return (int) Tenant::run($t, static function () use ($subnetId, $ip): int {
        $ipId = (int) Database::run("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname) VALUES (@tenant, ?, ?, 'in_use', '')", [$subnetId, $ip])->lastInsertRowid;
        return (int) Database::run('INSERT INTO ping_targets (tenant_id, ip_id, enabled) VALUES (@tenant, ?, 1)', [$ipId])->lastInsertRowid;
    });
};
$sA = $subnet($tA, '192.0.2.0/24');
$sB = $subnet($tB, '198.51.100.0/24');
$a1 = $target($tA, $sA, '192.0.2.1');
$a2 = $target($tA, $sA, '192.0.2.2');
$b1 = $target($tB, $sB, '198.51.100.1');
$bulk = [];
for ($i = 100; $i < 170; $i++) {
    $bulk[] = $target($tA, $sA, "192.0.2.{$i}");
}
$q('UPDATE ping_targets SET enabled = 0 WHERE id IN (' . implode(',', $bulk) . ')');
foreach ([$tA, $tB] as $t) {
    Tenant::run($t, static fn () => Settings::set('ping_monitor_enabled', 'true'));
}
$setInterval = static fn (int $t, ?int $s) => Tenant::run($t, static fn () => $s === null ? Settings::delete(PingMonitor::SETTING) : Settings::set(PingMonitor::SETTING, (string) $s));
$history = static fn (int $targetId) => (int) $q('SELECT COUNT(*) FROM ping_history ph JOIN ping_targets pt ON pt.ip_id = ph.ip_id AND pt.tenant_id = ph.tenant_id WHERE pt.id = ?', [$targetId])->fetchColumn();
$notes = static fn () => (int) $q('SELECT COUNT(*) FROM notifications')->fetchColumn();

// ---------------------------------------------------------------------------------------------
$step('Validation of a submitted interval');
foreach ([[10, 10], [3600, 3600], ['30', 30], [' 60 ', 60]] as [$in, $want]) {
    $ok(PingMonitor::interval($in) === $want, 'accepts ' . json_encode($in));
}
foreach ([0, -1, 9, 3601, 1000000000, '1e9', '30.5', 30.5, '', 'abc', "30' OR 1=1", '0x1e', true, false, null, [], [30], ['s' => 30]] as $bad) {
    $ok(PingMonitor::interval($bad) === null, 'refuses ' . json_encode($bad));
}
foreach ([[null, 30], ['45', 45], ['5', 30], ['junk', 30], ['99999', 30]] as [$stored, $want]) {
    $ok(PingMonitor::effective($stored) === $want, 'a stored ' . json_encode($stored) . " runs as {$want} s");
}

// ---------------------------------------------------------------------------------------------
$step('Fake clock: due-time scheduling per tenant');
$now = 1000.0;
$probeCost = 0.0;
$down = [];
$probed = [];
$clock = static function () use (&$now): float {
    return $now;
};
$probe = static function (array $ips) use (&$now, &$probeCost, &$down, &$probed): array {
    $probed[] = $ips;
    $now += $probeCost;
    return array_map(static fn (string $ip) => in_array($ip, $down, true) ? [false, null] : [true, 2], $ips);
};
$mon = new PingMonitor($probe, $clock, static function (string $line) use ($ok): void {
    $ok(false, 'the monitor logged an error: ' . $line);
});
$at = static function (float $t) use (&$now, $mon): array {
    $now = $t;
    return $mon->tick();
};
$setInterval($tA, 10);
$r = $at(1000);
$ok($r['pinged'] === [$a1, $b1, $a2], 'first tick: every target is due on first sight, the tenants taking turns (' . json_encode($r['pinged']) . ')');
$ok(!array_key_exists('pruned', $r), 'a tick has no pruning of its own');
$ok($history($a1) === 1 && $history($b1) === 1, 'one history row each, recorded in its own tenant');
$ok((int) $q('SELECT COUNT(*) FROM ping_history WHERE tenant_id = ? AND ip_id IN (SELECT ip_id FROM ping_targets WHERE tenant_id = ?)', [$tB, $tA])->fetchColumn() === 0, 'no A address lands in B');
$ok($r['sleep'] === 5.0, 'the next due is 10 s away; the daemon sleeps at most 5 s (' . $r['sleep'] . ')');
$r = $at(1005);
$ok($r['pinged'] === [], 'at +5 s nothing is due (A every 10 s, B every 30 s by default)');
$ok(abs($r['sleep'] - 5.0) < 1e-9, 'sleep until A is due: 5 s (' . $r['sleep'] . ')');
$r = $at(1009.9);
$ok($r['pinged'] === [] && abs($r['sleep'] - 0.1) < 1e-6, 'at +9.9 s still nothing; the daemon wakes 0.1 s later, exactly when A is due (' . $r['sleep'] . ')');
$r = $at(1010);
$ok($r['pinged'] === [$a1, $a2], 'at +10 s A is due, B is not');
$r = $at(1013);
$ok($r['pinged'] === [], 'A is not due again 3 s after its ping');
$r = $at(1023.5);
$ok($r['pinged'] === [$a1, $a2], 'a late tick at +23.5 s pings A');
$r = $at(1030);
$ok($r['pinged'] === [$b1], 'at +30 s B is due; A is not, its next due moved to +33.5 s, 10 s after it really ran');
$r = $at(1033.5);
$ok($r['pinged'] === [$a1, $a2], 'A at +33.5 s');
$r = $at(1059.9);
$ok(!in_array($b1, $r['pinged'], true), 'B not before +60 s');
$r = $at(1060);
$ok(in_array($b1, $r['pinged'], true), 'B at +60 s: 30 s after it was pinged');

$probeCost = 2.0;
$r = $at(1080);
$ok($r['pinged'] === [$a1, $a2], 'a probe that takes 2 s: A pinged at +80 s');
$r = $at(1089.9);
$ok($r['pinged'] === [], 'A is due 10 s after the probe started, not after it finished (+90 s)');
$r = $at(1090);
$ok(in_array($a1, $r['pinged'], true) && in_array($b1, $r['pinged'], true), 'at +90 s A and B are both due and both pinged');
$probeCost = 0.0;

$step('Fake clock: a change between ticks applies on the next tick, with no restart');
$setInterval($tB, 3600);
$setInterval($tA, 60);
$pings = ['a' => 0, 'b' => 0];
for ($t = 1095; $t <= 1300; $t += 5) {
    $r = $at($t);
    $pings['a'] += (int) in_array($a1, $r['pinged'], true);
    $pings['b'] += (int) in_array($b1, $r['pinged'], true);
}
$ok($pings['a'] === 3 && $pings['b'] === 0, "A at 60 s is pinged at +150, +210, +270; B at 3600 s not at all over 205 s (A {$pings['a']}, B {$pings['b']})");
$setInterval($tB, 10);
$r = $at(1301);
$ok($r['pinged'] === [$b1], 'B switched from 3600 s to 10 s: due at once (last pinged at +90 s), pinged on the next tick');
$r = $at(1311);
$ok($r['pinged'] === [$b1], 'and every 10 s after that');
$setInterval($tB, null);
$r = $at(1321);
$ok($r['pinged'] === [], 'B back to the default 30 s: not due 10 s after its last ping');
$r = $at(1341);
$ok(in_array($b1, $r['pinged'], true), 'due 30 s after it');

$step('Fake clock: tenants stay independent');
$q('UPDATE ping_targets SET enabled = 1 WHERE id IN (' . implode(',', $bulk) . ')');
$setInterval($tA, 10);
$setInterval($tB, 30);
$probed = [];
$probeCost = 2.0;
$r = $at(1350);
$ok(count($r['pinged']) === 70 && array_intersect($r['pinged'], [$a1, $a2, $b1]) === [], '70 newly enabled A targets are pinged at once; A\'s two (due at +351 s) and B (+371 s) are not (' . count($r['pinged']) . ')');
$ok(count($probed) === 3 && max(array_map('count', $probed)) === PingMonitor::BATCH, 'in batches of ' . PingMonitor::BATCH . ' probed together (' . implode('+', array_map('count', $probed)) . ')');
$r = $at(1371);
$ok(count($r['pinged']) === 73 && in_array('198.51.100.1', $probed[3] ?? [], true) && $r['pinged'][1] === $b1, 'at +371 s B is due with all 72 A targets: tenants take turns, so B is in the first batch, not behind A\'s 72 (' . count($r['pinged']) . ')');
$ok($r['sleep'] <= PingMonitor::MAX_SLEEP, 'and the daemon wakes again within 5 s');
$probeCost = 0.0;
$q('UPDATE ping_targets SET enabled = 0 WHERE id IN (' . implode(',', $bulk) . ')');

Tenant::run($tB, static fn () => Settings::set('ping_monitor_enabled', 'false'));
$r = $at(1500);
$ok($r['pinged'] === [$a1, $a2], 'B with the monitor off is skipped; A keeps its schedule');
Tenant::run($tB, static fn () => Settings::set('ping_monitor_enabled', 'true'));
$r = $at(1501);
$ok($r['pinged'] === [$b1], 'B on again: pinged on the next tick');

$step('Fake clock: the monitor leaves ping history retention to the worker');
$old = static fn () => $q("INSERT INTO ping_history (tenant_id, ip_id, latency, reachable, checked_at) SELECT tenant_id, ip_id, 1, 1, UTC_TIMESTAMP() - INTERVAL 40 DAY FROM ping_targets WHERE id = ?", [$a1]);
$stale = static fn () => (int) $q('SELECT COUNT(*) FROM ping_history WHERE checked_at < UTC_TIMESTAMP() - INTERVAL 30 DAY')->fetchColumn();
$setInterval($tA, 3600);
$setInterval($tB, 3600);
$old();
$r = $at(1600);
$ok($r['pinged'] === [] && !array_key_exists('pruned', $r) && $stale() === 1, 'a tick with nothing due leaves old history untouched: the worker prunes it by the tenant retention settings');
$r = $at(1700);
$ok($r['pinged'] === [] && $stale() === 1, 'and 100 s later still untouched');
$r = $at(1900);
$ok($r['pinged'] === [] && $stale() === 1, 'and 300 s later still untouched');
$ok($r['sleep'] === 5.0, 'with nothing due for an hour the daemon still ticks every 5 s');

// ---------------------------------------------------------------------------------------------
$step('The setting through the app: round trip, bounds, audit; saving it pings and raises nothing');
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
$cookie = null;
$http = static function (string $method, string $path, mixed $body = null) use ($base, &$cookie): array {
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : (is_string($body) ? $body : json_encode($body)), 'ignore_errors' => true, 'timeout' => 30,
    ]]));
    $status = 0;
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        }
    }
    return ['status' => $status, 'json' => json_decode((string) $resp, true), 'body' => (string) $resp];
};
$r = $http('POST', '/api/auth/login', ['username' => 'pm-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200, "admin logs in ({$r['status']})") || exit(1);
$stored = static fn (int $t) => $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ping_monitor_interval'", [$t])->fetchColumn();
$setInterval($tA, null);
$setInterval($tB, 3600);
$r = $http('GET', '/api/settings');
$ok($r['status'] === 200 && !array_key_exists('ping_monitor_interval', $r['json'] ?? []), 'GET /api/settings carries no interval until one is saved (the page shows the 30 s default)');
$rows = (int) $q('SELECT COUNT(*) FROM ping_history')->fetchColumn();
$n0 = $notes();
$audit0 = (int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.update'")->fetchColumn();
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 120]);
$ok($r['status'] === 200 && ($r['json']['ping_monitor_interval'] ?? null) === '120' && $stored($tA) === '120', 'PUT 120 is saved and returned as "120" (' . $r['status'] . ')');
$ok($stored($tB) === '3600', 'tenant B keeps its own 3600');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update' AND details LIKE '%\"ping_monitor_interval\":\"120\"%'", [$tA])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.update'")->fetchColumn() === $audit0 + 1, 'audited once, in tenant A, with the saved value');
$ok((int) $q('SELECT COUNT(*) FROM ping_history')->fetchColumn() === $rows && $notes() === $n0, 'saving the interval pinged nothing and raised nothing');
$r = $http('GET', '/api/ping/targets');
$ok($r['status'] === 200 && array_unique(array_column($r['json'] ?? [], 'interval_ms')) === [120000], 'GET /api/ping/targets reports interval_ms from the tenant setting (120000)');
foreach ([0, -1, 9, 3601, 1000000000, '1e9', 'abc', "60; DROP TABLE ping_targets", true, null, [], [60], ['s' => 60]] as $bad) {
    $r = $http('PUT', '/api/settings', ['ping_monitor_interval' => $bad]);
    $ok($r['status'] === 400 && $stored($tA) === '120', 'refused with 400: ' . json_encode($bad) . " ({$r['status']})");
}
$r = $http('PUT', '/api/settings', '{"ping_monitor_interval": 1e400}');
$ok($r['status'] >= 400 && $r['status'] < 500 && $stored($tA) === '120', "a JSON number out of float range is a 4xx ({$r['status']})");
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 60, 'ping_monitor_enabled' => true]);
$ok($r['status'] === 200 && $stored($tA) === '60', 'saved with the rest of the panel');
$ok($http('PUT', '/api/settings', ['ping_monitor_interval' => 3601, 'alert_subnet_threshold' => '42'])['status'] === 400
    && Tenant::run($tA, static fn () => Settings::get('alert_subnet_threshold')) !== '42', 'a bad interval refuses the whole save');

if (getenv('PM_NO_BROWSER') === '1') {
    fwrite(STDOUT, "== Render check SKIPPED (PM_NO_BROWSER=1): Settings → Ping Monitor was not rendered\n");
} elseif (!is_dir($root . '/scripts/docs/node_modules/playwright')) {
    $ok(false, 'the render check needs Playwright: cd scripts/docs && npm ci && npx playwright install chromium (or PM_NO_BROWSER=1 to skip it)');
} else {
    $step('Render check: Settings → Ping Monitor in Chromium (tests/settings-render-check.mjs)');
    $shots = getenv('PM_SHOTS') ?: '';
    $render = proc_open(['env', 'NODE_PATH=' . $root . '/scripts/docs/node_modules', 'node', 'tests/settings-render-check.mjs', $base, (string) $cookie, $shots],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $renderPipes, $root);
    $renderOut = stream_get_contents($renderPipes[1]) . stream_get_contents($renderPipes[2]);
    $renderCode = proc_close($render);
    fwrite(STDOUT, preg_replace('/^/m', '   ', rtrim($renderOut)) . "\n");
    $ok($renderCode === 0, "the render check passed (exit {$renderCode})");
    $ok($stored($tA) === '120' && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update' AND details LIKE '%\"ping_monitor_interval\":\"120\"%'", [$tA])->fetchColumn() === 2,
        'what the page saved is in the database and audited');
}

$step('Alerts through the scheduler: unchanged');
$setInterval($tA, 10);
$setInterval($tB, 3600);
$down = ['192.0.2.1'];
$type = static fn (string $t, string $subject) => (int) $q('SELECT COUNT(*) FROM notifications WHERE type = ? AND subject = ?', [$t, $subject])->fetchColumn();
$r = $at(5000);
$ok(in_array($a1, $r['pinged'], true) && $type('ping_failed', '192.0.2.1') === 1, 'the first failed ping raises one ping_failed');
$r = $at(5010);
$ok(in_array($a1, $r['pinged'], true) && $type('ping_failed', '192.0.2.1') === 1, 'a repeat failure raises nothing more');
$n1 = $notes();
$setInterval($tA, 30);
$r = $at(5020);
$ok($r['pinged'] === [] && $notes() === $n1, 'changing the interval alone pings nothing and raises nothing');
$down = [];
$r = $at(5040);
$ok(in_array($a1, $r['pinged'], true) && $type('ping_recovered', '192.0.2.1') === 1, 'the answer raises one ping_recovered');
$ok($type('ping_failed', '192.0.2.2') === 0 && $type('ping_recovered', '192.0.2.2') === 0, 'a steady address raises nothing');

// ---------------------------------------------------------------------------------------------
if ($live) {
    $step('The real daemon for ~25 s: A at 10 s; B at 3600 s, switched to 10 s while it runs');
    $q('DELETE FROM ping_history');
    $setInterval($tA, 10);
    $setInterval($tB, 3600);
    $q('UPDATE ping_targets SET enabled = 0 WHERE id = ?', [$a2]);
    $daemonEnv = $appEnv + ['PING_PATH' => $root . '/tests/stubs/ping'];
    $envPrefix = '';
    foreach ($daemonEnv as $k => $v) {
        $envPrefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $log = "{$tmp}/daemon.log";
    $started = microtime(true);
    $daemon = proc_open('exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' bin/ping-monitor.php',
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']], $daemonPipes, $root);
    usleep(4_000_000);
    $setInterval($tB, 10);
    usleep((int) ((24.5 - (microtime(true) - $started)) * 1_000_000));
    $stopAt = microtime(true);
    proc_terminate($daemon, 15);
    while (($st = proc_get_status($daemon))['running'] && microtime(true) - $stopAt < 10) {
        usleep(50_000);
    }
    $exit = $st['running'] ? -1 : $st['exitcode'];
    proc_close($daemon);
    $stopped = microtime(true) - $stopAt;
    $daemonOut = (string) @file_get_contents($log);
    $ok($exit === 0 && str_contains($daemonOut, '[PingMonitor] Stopped.') && $stopped < 2.0, sprintf('SIGTERM stops it cleanly within %.1f s (exit %s): %s', $stopped, var_export($exit, true), substr($daemonOut, -300)));
    $ok(!str_contains($daemonOut, 'Error'), 'no error in its log');
    $times = static fn (int $targetId) => array_map('strtotime', array_column($q('SELECT ph.checked_at FROM ping_history ph JOIN ping_targets pt ON pt.ip_id = ph.ip_id AND pt.tenant_id = ph.tenant_id WHERE pt.id = ? ORDER BY ph.id', [$targetId])->fetchAll(), 'checked_at'));
    $gaps = static function (array $ts): array {
        $g = [];
        for ($i = 1; $i < count($ts); $i++) {
            $g[] = $ts[$i] - $ts[$i - 1];
        }
        return $g;
    };
    $ta = $times($a1);
    $tb = $times($b1);
    $ok(count($ta) === 3 && array_filter($gaps($ta), static fn ($g) => $g < 9 || $g > 11) === [], 'A was pinged at 0, ~10 and ~20 s: ' . count($ta) . ' pings, gaps ' . json_encode($gaps($ta)) . ' s');
    $ok(count($tb) === 3 && array_filter($gaps($tb), static fn ($g) => $g < 9 || $g > 11) === [], 'B, switched to 10 s at +4 s without a restart, followed at ~10 and ~20 s: ' . count($tb) . ' pings, gaps ' . json_encode($gaps($tb)) . ' s');
    $ok($times($a2) === [], 'a disabled target is never pinged');
}

// ---------------------------------------------------------------------------------------------
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
