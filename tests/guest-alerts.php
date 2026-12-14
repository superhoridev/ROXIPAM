<?php

declare(strict_types=1);

/*
 * Guest-aware alerting, against tests/fake-proxmox.php (a fake Proxmox VE API) and the real scanner
 * and ping monitor code paths (Scanner::persistResults, PingRecorder::record), on a fresh database:
 *
 *   a stopped guest whose IP does not answer raises nothing (no incident, no flap count), a running
 *   guest's does (with the guest named), a stopped guest whose IP answers raises one anomaly per
 *   transition, an expected-offline address whose guest turns unknown raises its held-back outage
 *   once, a guest started while expected offline raises no recovery whichever producer sees it
 *   answer first, a guest removed mid-flight is orphaned exactly as before and alerts as before, a
 *   guest started between the probe and the notification is not suppressed on stale state, a token
 *   failure (and a stale, locked or unknown state) leaves power unknown and suppresses nothing; the
 *   Virtualizor and Proxmox states map to running / stopped / unknown; a sync never changes an IP's
 *   status; 200 up/down cycles inside the burst window make one group whose cycle count is 200, and
 *   it stays findable once read or dismissed; tenant A's stopped-guest setting never changes tenant
 *   B's alerts, and no guest name crosses tenants; the API shows allocation and power apart from
 *   status and refuses a bad setting; --down 7 removes schema version 8 and an upgrade brings it back.
 *
 *   scripts/check-guest-alerts.sh        (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/guest-alerts.php           (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
$secretKey = base64_encode(random_bytes(32));
$appKey = base64_encode(random_bytes(32));
$appEnv = ['TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => $secretKey, 'APP_KEY' => $appKey, 'PROXMOX_TIMEOUT' => '2', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
foreach ($appEnv as $k => $v) {
    putenv("{$k}={$v}");
    $_ENV[$k] = $v;
}
require $root . '/bootstrap.php';

use App\Hypervisor\GuestAlerts;
use App\Hypervisor\GuestState;
use App\Hypervisor\Orphans;
use App\Proxmox\Servers as ProxmoxServers;
use App\Proxmox\Sync as ProxmoxSync;
use App\Scanner\PingMonitor;
use App\Scanner\PingRecorder;
use App\Scanner\Scanner;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Virtualizor\Parser as VirtualizorParser;

const PASSWORD = 'guest-alerts-pass-1';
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
$tmp = sys_get_temp_dir() . '/roxipam-guest-alerts-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (tenant A), tenant B, one TEST-NET subnet each');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
$ok(Tenant::system(Migrator::storedVersion(...)) === Migrator::VERSION, 'fresh install is schema version ' . Migrator::VERSION);
[$code, $out] = $sh('bin/create-admin.php ga-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
$tA = (int) $q('SELECT id FROM tenants ORDER BY id LIMIT 1')->fetchColumn();
$tB = Tenant::system(static fn () => Tenants::create('Tenant B', false, false));
Tenant::run($tB, static fn () => Tenants::seed());
$subnet = static fn (int $t, string $cidr) => Tenant::run($t, static fn () => Database::run('INSERT INTO subnets (tenant_id, cidr, name) VALUES (@tenant, ?, ?)', [$cidr, 'TEST ' . $cidr])->lastInsertRowid);
$sA = $subnet($tA, '192.0.2.0/24');
$sB = $subnet($tB, '192.0.2.0/24');
$sB2 = $subnet($tB, '198.51.100.0/24');
foreach ([$tA, $tB] as $t) {
    Tenant::run($t, static fn () => Settings::set('virtualizor_sync_interval', '0'));
}
$ok(Tenant::run($tA, GuestAlerts::mode(...)) === 'suppress' && Tenant::run($tB, GuestAlerts::mode(...)) === 'suppress', 'the stopped-guest setting defaults to suppress in both tenants');
$ok(Tenant::run($tA, static fn () => Settings::get(GuestAlerts::SETTING)) === null, 'nothing is stored until a tenant chooses (no new row on upgrade)');

// ---------------------------------------------------------------------------------------------
$step('Provider-neutral power state');
foreach ([
    'running' => 'running', 'stopped' => 'stopped', 'suspended' => 'stopped', 'network-suspended' => 'unknown', 'bandwidth-suspended' => 'unknown',
    'locked' => 'unknown', 'rescue' => 'unknown', 'unknown' => 'unknown', '' => 'unknown',
] as $raw => $want) {
    $ok(GuestState::normalize($raw) === $want, "state '{$raw}' reads {$want}");
}
$ok(GuestState::normalize(VirtualizorParser::state([], ['power' => 1])) === 'running', 'Virtualizor vs_status 1 reads running');
$ok(GuestState::normalize(VirtualizorParser::state([], ['power' => 0])) === 'stopped', 'Virtualizor vs_status 0 reads stopped');
$ok(GuestState::normalize(VirtualizorParser::state([], null)) === 'unknown', 'Virtualizor without a status entry reads unknown');
$ok(GuestState::normalize(VirtualizorParser::state(['suspended' => 1], ['power' => 1])) === 'stopped', 'a suspended Virtualizor VPS reads stopped');
$ok(GuestState::normalize(VirtualizorParser::state(['locked' => 1], ['power' => 0])) === 'unknown', 'a locked Virtualizor VPS reads unknown');

// ---------------------------------------------------------------------------------------------
$step('Fake Proxmox (tenant A): sync links 192.0.2.10 (100 running), .20 (102 stopped), .30 (200 running)');
$probe = stream_socket_server('tcp://127.0.0.1:0');
$fakePort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$state = "{$tmp}/state.json";
$fake = proc_open(
    [PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$fakePort}", "--state={$state}", '--init'],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/fake.out", 'a'], 2 => ['file', "{$tmp}/fake.out", 'a']],
    $fakePipes,
    $root
);
register_shutdown_function(static function () use ($fake, $tmp): void {
    if (is_resource($fake)) {
        proc_terminate($fake);
    }
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});
for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $fakePort); $i++) {
    usleep(100_000);
}
$setState = static function (callable $fn) use ($state): void {
    $s = json_decode((string) file_get_contents($state), true);
    $fn($s);
    file_put_contents($state, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
};
$guestStatus = static function (int $vmid, string $status) use ($setState): void {
    $setState(static function (array &$s) use ($vmid, $status): void {
        foreach ($s['guests'] as &$g) {
            if ((int) $g['vmid'] === $vmid) {
                $g['status'] = $status;
            }
        }
    });
};
$pve = Tenant::run($tA, static fn () => ProxmoxServers::create('pve-lab', '127.0.0.1', $fakePort, false, 'roxipam@pve!sync', SECRET, null));
$sync = static fn () => Tenant::run($tA, static fn () => ProxmoxSync::run('manual'));
$r = $sync();
$ok(($r['servers'][0]['status'] ?? null) === 'ok', 'the first sync is ok: ' . json_encode($r['servers'][0]['status'] ?? $r));
$ipRow = static fn (int $t, string $ip, int $subnetId) => Tenant::run($t, static fn () => Database::get('SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND subnet_id = ? AND ip = ?', [$subnetId, $ip]));
foreach (['192.0.2.10' => '100', '192.0.2.20' => '102', '192.0.2.30' => '200'] as $ip => $vmid) {
    $row = $ipRow($tA, $ip, $sA);
    $ok($row && $row['vmid'] === $vmid, "{$ip} linked to guest {$vmid}");
}
$id10 = (int) $ipRow($tA, '192.0.2.10', $sA)['id'];
$id20 = (int) $ipRow($tA, '192.0.2.20', $sA)['id'];
$id30 = (int) $ipRow($tA, '192.0.2.30', $sA)['id'];
$gs = static fn (int $t, int $id) => Tenant::run($t, static fn () => GuestState::forIp($id));
$ok($gs($tA, $id10)['allocation'] === 'allocated' && $gs($tA, $id10)['power'] === 'running', '.10 reads allocated, running');
$ok($gs($tA, $id20)['power'] === 'stopped' && $gs($tA, $id20)['guest']['name'] === 'app-cloudinit' && $gs($tA, $id20)['guest']['server'] === 'pve-lab', '.20 reads stopped, app-cloudinit on pve-lab');

$setStatus = static fn (int $t, int $id, string $status) => Tenant::run($t, static fn () => Database::run('UPDATE ip_addresses SET status = ? WHERE id = ? AND tenant_id = @tenant', [$status, $id]));
foreach ([$id10, $id20, $id30] as $id) {
    $setStatus($tA, $id, 'free');
}
$sync();
$ok(array_unique(array_map(static fn ($id) => $ipRow($tA, ['192.0.2.10', '192.0.2.20', '192.0.2.30'][array_search($id, [$id10, $id20, $id30], true)], $sA)['status'], [$id10, $id20, $id30])) === ['free'],
    'a sync never changes the status (reachability) of an already linked IP');
foreach ([$id10, $id20, $id30] as $id) {
    $setStatus($tA, $id, 'in_use');
}

// The probe helpers: the scanner's persist step and the ping monitor's record step, as the daemons run them.
$scanAt = static function (int $t, string $ip, bool $up): void {
    Tenant::run($t, static function () use ($ip, $up): void {
        $pre = (Scanner::localContext()['previousState'])([$ip]);
        $host = ['ip' => $ip, 'hostname' => '', 'status' => $up ? 'in_use' : 'free', 'os' => 'unknown', 'ports' => [], 'latency' => null, 'scan_reason' => 'test', '_score' => $up ? 60 : 0];
        Scanner::persistResults(1, [$ip], [$host], $pre, null, false, gmdate('Y-m-d H:i:s'));
    });
};
$pingAt = static function (int $t, string $ip, bool $up, ?int $subnetId = null): string {
    return Tenant::run($t, static function () use ($ip, $up, $subnetId): string {
        $row = Database::get(
            'SELECT id AS ip_id, ip, hostname, status, vmid, guest_alert FROM ip_addresses WHERE tenant_id = @tenant AND ip = ?' . ($subnetId ? ' AND subnet_id = ?' : '') . ' LIMIT 1',
            $subnetId ? [$ip, $subnetId] : [$ip]
        );
        Database::run('INSERT IGNORE INTO ping_targets (tenant_id, ip_id, enabled) VALUES (@tenant, ?, 1)', [$row['ip_id']]);
        return PingRecorder::record($row, $up, $up ? 3 : null);
    });
};
$notes = static fn (int $t, string $where = '1=1', array $p = []) => Tenant::run($t, static fn () => Database::all("SELECT * FROM notifications WHERE tenant_id = @tenant AND {$where} ORDER BY id", $p));
$count = static fn (int $t, string $where = '1=1', array $p = []) => count($notes($t, $where, $p));

// ---------------------------------------------------------------------------------------------
$step('Stopped guest, IP unreachable: no incident, no flap counter (scan and 20 ping probes)');
$before = $count($tA);
$scanAt($tA, '192.0.2.20', false);
$ok($count($tA) === $before, 'the scan raises nothing for app-cloudinit\'s address');
$ok($ipRow($tA, '192.0.2.20', $sA)['status'] === 'free', 'reachability is still recorded: status free');
$ok(str_starts_with((string) $ipRow($tA, '192.0.2.20', $sA)['guest_alert'], 'expected:'), 'the IP holds the expected-offline condition');
$outcomes = [];
for ($i = 0; $i < 20; $i++) {
    $outcomes[] = $pingAt($tA, '192.0.2.20', false);
}
$ok($count($tA) === $before, '20 failed pings raise nothing');
$ok(array_unique($outcomes) === ['held'], 'every probe holds the condition: ' . implode(',', array_unique($outcomes)));
$ok((int) Tenant::run($tA, static fn () => Database::scalar('SELECT COALESCE(SUM(flaps), 0) FROM notification_groups WHERE tenant_id = @tenant')) === 0, 'no group counts a flap');

// ---------------------------------------------------------------------------------------------
$step('Running guest, IP unreachable: a normal incident naming the guest');
$scanAt($tA, '192.0.2.10', false);
$off = $notes($tA, "type = 'ip_offline' AND subject = '192.0.2.10'");
$ok(count($off) === 1, 'one ip_offline for .10');
$ok(isset($off[0]) && str_contains($off[0]['message'], 'guest web-agent (#100) on pve-lab is running'), 'the message names the guest and its power: ' . ($off[0]['message'] ?? ''));
$ok(isset($off[0]) && $off[0]['guest'] === 'guest web-agent (#100) on pve-lab' && $off[0]['guest_power'] === 'running', 'the notification stores the guest and power it was about');
$pingAt($tA, '192.0.2.10', true);
$pingAt($tA, '192.0.2.10', false);
$pf = $notes($tA, "type = 'ping_failed' AND subject = '192.0.2.10'");
$ok(count($pf) === 1 && $pf[0]['guest_power'] === 'running' && str_contains($pf[0]['message'], 'web-agent'), 'the ping monitor raises ping_failed for the running guest, naming it');

// ---------------------------------------------------------------------------------------------
$step('Stopped guest, IP answers: one anomaly per transition');
for ($i = 0; $i < 5; $i++) {
    $pingAt($tA, '192.0.2.20', true);
}
$scanAt($tA, '192.0.2.20', true);
$an = $notes($tA, "type = 'guest_anomaly'");
$ok(count($an) === 1, 'five answering pings and a scan raise one anomaly (' . count($an) . ')');
$ok(isset($an[0]) && str_contains($an[0]['title'], '192.0.2.20') && str_contains($an[0]['message'], 'app-cloudinit') && $an[0]['severity'] === 'warning' && $an[0]['guest_power'] === 'stopped', 'the anomaly names the guest and the stopped state');
$ok($count($tA, "type IN ('ping_recovered', 'ping_failed', 'ip_offline') AND subject = '192.0.2.20'") === 0, 'no recovery or outage for the stopped guest\'s address');
$pingAt($tA, '192.0.2.20', false);
$pingAt($tA, '192.0.2.20', true);
$ok($count($tA, "type = 'guest_anomaly'") === 2, 'going quiet and answering again is a new transition: a second anomaly');
$pingAt($tA, '192.0.2.20', false);

// ---------------------------------------------------------------------------------------------
$step('Guest state changed between probe and notification: no stale suppression');
$scanAt($tA, '192.0.2.20', false);
$ok(str_starts_with((string) $ipRow($tA, '192.0.2.20', $sA)['guest_alert'], 'expected:'), '.20 is expected offline while 102 is stopped');
$pre = Tenant::run($tA, static fn () => (Scanner::localContext()['previousState'])(['192.0.2.20']));
$probeResult = ['ip' => '192.0.2.20', 'hostname' => '', 'status' => 'free', 'os' => 'unknown', 'ports' => [], 'latency' => null, 'scan_reason' => 'test', '_score' => 0];
$guestStatus(102, 'running');
$sync();
$ok($gs($tA, $id20)['power'] === 'running', 'the sync turns the badge to running without a rescan');
Tenant::run($tA, static fn () => Scanner::persistResults(2, ['192.0.2.20'], [$probeResult], $pre, null, false, gmdate('Y-m-d H:i:s')));
$o = $notes($tA, "type = 'ip_offline' AND subject = '192.0.2.20'");
$ok(count($o) === 1 && $o[0]['guest_power'] === 'running', 'the probe taken while stopped notifies with the state read at notification time: an outage of a running guest');
$ok($ipRow($tA, '192.0.2.20', $sA)['guest_alert'] === null, 'the expected-offline condition is released');
$pingAt($tA, '192.0.2.20', false);
$ok($count($tA, "type IN ('ip_offline', 'ping_failed') AND subject = '192.0.2.20'") === 1, 'the ping monitor does not raise the same outage again');
$guestStatus(102, 'stopped');
$sync();

// ---------------------------------------------------------------------------------------------
$step('Token or permission failure: power unknown, nothing suppressed');
$pingAt($tA, '192.0.2.20', true);
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['secret'] = '00000000-0000-4000-8000-000000000000';
});
$r = $sync();
$ok(($r['servers'][0]['status'] ?? null) === 'failed', 'the sync with a revoked token fails');
$g = $gs($tA, $id20);
$ok($g['power'] === 'unknown' && $g['guest']['unknown_reason'] === 'sync-failing', '.20 reads unknown (sync failing), not the last stored stopped');
$before = $count($tA, "type = 'ping_failed' AND subject = '192.0.2.20'");
$pingAt($tA, '192.0.2.20', false);
$pf = $notes($tA, "type = 'ping_failed' AND subject = '192.0.2.20'");
$ok(count($pf) === $before + 1 && end($pf)['guest_power'] === 'unknown', 'an unreachable IP of a guest in an unknown state raises the normal outage');
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['secret'] = SECRET;
});
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['privs'] = [];
});
$r = $sync();
$ok(in_array($r['servers'][0]['status'] ?? null, ['failed', 'partial'], true), 'a token without VM.Audit fails the sync: ' . ($r['servers'][0]['status'] ?? '?'));
$ok($gs($tA, $id20)['power'] === 'unknown', 'and power stays unknown');
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['privs'] = ['VM.Audit', 'Sys.Audit', 'Datastore.Audit', 'VM.GuestAgent.Audit', 'VM.PowerMgmt', 'VM.Console', 'VM.Config.Options'];
});
$r = $sync();
$ok(($r['servers'][0]['status'] ?? null) === 'ok' && $gs($tA, $id20)['power'] === 'stopped', 'with the token fixed the state is trusted again');
Tenant::run($tA, static fn () => Database::run("UPDATE virtualizor_vps SET last_synced_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE tenant_id = @tenant AND vpsid = '102'"));
$ok($gs($tA, $id20)['power'] === 'unknown' && $gs($tA, $id20)['guest']['unknown_reason'] === 'stale', 'a state no sync confirmed within the freshness window reads unknown');
$sync();

// ---------------------------------------------------------------------------------------------
$step('Expected offline, then power turns unknown while the address stays down: the held-back outage is raised once');
$pingAt($tA, '192.0.2.20', true);
$pingAt($tA, '192.0.2.20', false);
$pingAt($tA, '192.0.2.20', false);
$ok(str_starts_with((string) $ipRow($tA, '192.0.2.20', $sA)['guest_alert'], 'expected:'), '.20 is expected offline, down for several probes');
$events = static fn () => (int) Tenant::run($tA, static fn () => Database::scalar("SELECT COALESCE(SUM(1 + repeats), 0) FROM notifications WHERE tenant_id = @tenant AND type IN ('ping_failed', 'ip_offline') AND subject = '192.0.2.20'"));
$before = $events();
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['secret'] = '00000000-0000-4000-8000-000000000000';
});
$sync();
$ok($gs($tA, $id20)['power'] === 'unknown', 'the token is revoked: power unknown');
$ok($pingAt($tA, '192.0.2.20', false) === 'down', 'the next failed probe, with no new reachability edge, raises the outage');
$ok($pingAt($tA, '192.0.2.20', false) === 'none' && $events() === $before + 1, 'once (' . ($events() - $before) . ')');
$scanAt($tA, '192.0.2.20', false);
$ok($events() === $before + 1, 'the scanner does not raise it again');
$setState(static function (array &$s): void {
    $s['tokens']['roxipam@pve!sync']['secret'] = SECRET;
});
$sync();

$step('Expected offline, guest started, the scanner sees it answer first: the ping monitor raises no recovery');
$pingAt($tA, '192.0.2.20', true);
$pingAt($tA, '192.0.2.20', false);
$scanAt($tA, '192.0.2.20', false);
$ok(str_starts_with((string) $ipRow($tA, '192.0.2.20', $sA)['guest_alert'], 'expected:'), '.20 is expected offline again');
$guestStatus(102, 'running');
$sync();
$all20 = static fn () => (int) Tenant::run($tA, static fn () => Database::scalar("SELECT COALESCE(SUM(1 + repeats), 0) FROM notifications WHERE tenant_id = @tenant AND subject = '192.0.2.20'"));
$before = $all20();
$scanAt($tA, '192.0.2.20', true);
$ok($pingAt($tA, '192.0.2.20', true) === 'cleared', 'the first answering ping after the scan is swallowed');
$ok($all20() === $before, 'no ping_recovered (or any other event) for the outage that was never raised');
$ok($ipRow($tA, '192.0.2.20', $sA)['guest_alert'] === null, 'and the marker is gone');
$ok($pingAt($tA, '192.0.2.20', false) === 'down' && $pingAt($tA, '192.0.2.20', true) === 'up', 'later outages and recoveries of the running guest alert normally');
$guestStatus(102, 'stopped');
$sync();
$pingAt($tA, '192.0.2.20', false);

// ---------------------------------------------------------------------------------------------
$step('Guest removed mid-flight: orphaned exactly as before, alerts as before');
$setState(static function (array &$s): void {
    $s['guests'] = array_values(array_filter($s['guests'], static fn ($g) => (int) $g['vmid'] !== 200));
});
$r = $sync();
$row30 = $ipRow($tA, '192.0.2.30', $sA);
$ok($row30['virt_orphaned_at'] !== null && $row30['vmid'] === '200' && $row30['status'] === 'in_use', '.30 is flagged orphaned, its link and status kept');
$ok(Tenant::run($tA, static fn () => Database::scalar("SELECT removed_at FROM virtualizor_vps WHERE tenant_id = @tenant AND vpsid = '200'")) !== null, 'the guest record is marked removed');
$g = $gs($tA, $id30);
$ok($g['allocation'] === 'orphaned' && $g['power'] === 'unknown', '.30 reads orphaned, power unknown');
$scanAt($tA, '192.0.2.30', false);
$ok($count($tA, "type = 'ip_offline' AND subject = '192.0.2.30'") === 1, 'its outage is raised as for an address without a guest');
$res = Tenant::run($tA, static fn () => Orphans::resolve($id30, 'unlink', 'ga-admin', 'Proxmox', 'proxmox'));
$ok(($res['ok'] ?? false) === true && $ipRow($tA, '192.0.2.30', $sA)['vmid'] === null, 'the orphan review still unlinks it');
$ok($gs($tA, $id30)['allocation'] === 'free' && $gs($tA, $id30)['power'] === null, 'and it reads free (no guest)');

// ---------------------------------------------------------------------------------------------
$step('Tenant B: a Virtualizor VPS, notify-and-mark, and a link that points at tenant A\'s guest');
Tenant::run($tB, static fn () => Settings::set(GuestAlerts::SETTING, 'notify'));
$virtB = Tenant::run($tB, static function (): int {
    $sid = Database::run("INSERT INTO virtualizor_servers (tenant_id, source, provider, name, host, last_sync_status) VALUES (@tenant, 'ui', 'virtualizor', 'virt-b', 'virt-b.example.com', 'ok')")->lastInsertRowid;
    Database::run("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, hostname, state, last_synced_at) VALUES (@tenant, ?, '501', 'b-mail', 'mail.example.com', 'stopped', UTC_TIMESTAMP())", [$sid]);
    Database::run("INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, hostname, state, last_synced_at) VALUES (@tenant, ?, '502', 'b-locked', 'locked.example.com', 'locked', UTC_TIMESTAMP())", [$sid]);
    return $sid;
});
$mkIp = static fn (int $t, int $subnetId, string $ip, ?int $sid, ?string $vmid, ?string $vname) => (int) Tenant::run($t, static fn () => Database::run(
    "INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, hostname, vmid, vname, vserver, virt_server_id) VALUES (@tenant, ?, ?, 'in_use', '', ?, ?, ?, ?)",
    [$subnetId, $ip, $vmid, $vname, $sid === null ? null : 'virt-b', $sid]
)->lastInsertRowid);
$b20 = $mkIp($tB, $sB, '192.0.2.20', $virtB, '501', 'b-mail');
$b21 = $mkIp($tB, $sB, '192.0.2.21', $virtB, '502', 'b-locked');
$bTrap = $mkIp($tB, $sB, '192.0.2.22', $pve, '102', 'b-own-name');
$ok($gs($tB, $b20)['power'] === 'stopped' && $gs($tB, $b20)['guest']['provider'] === 'virtualizor', 'tenant B\'s Virtualizor VPS reads stopped');
$trap = $gs($tB, $bTrap);
$ok($trap['power'] === 'unknown' && $trap['guest']['name'] === 'b-own-name' && $trap['guest']['server'] === 'virt-b', 'a link carrying tenant A\'s server id resolves to nothing of tenant A (no app-cloudinit, no pve-lab)');

$scanAt($tB, '192.0.2.20', false);
for ($i = 0; $i < 10; $i++) {
    $pingAt($tB, '192.0.2.20', false, $sB);
}
$st = $notes($tB, "type = 'guest_stopped'");
$ok(count($st) === 1, 'notify-and-mark: one expected-offline line for a scan and 10 failed pings (' . count($st) . ')');
$ok(isset($st[0]) && $st[0]['severity'] === 'info' && $st[0]['state'] === 'expected' && str_contains($st[0]['message'], 'b-mail'), 'it is low severity, marked expected, naming b-mail');
$ok($count($tB, "type IN ('ip_offline', 'ping_failed') AND subject = '192.0.2.20'") === 0, 'and no outage');
$ok($count($tA, "type = 'guest_stopped'") === 0, 'tenant A (suppress) still has no expected-offline line: B\'s setting does not reach it');
$scanAt($tA, '192.0.2.20', true);
$scanAt($tA, '192.0.2.20', false);
$ok($count($tA, "type = 'guest_stopped'") === 0, 'a new expected-offline transition in tenant A stays silent');
Tenant::run($tA, static fn () => Settings::set(GuestAlerts::SETTING, 'notify'));
Tenant::run($tB, static fn () => Settings::set(GuestAlerts::SETTING, 'suppress'));
$scanAt($tB, '192.0.2.20', true);
$scanAt($tB, '192.0.2.20', false);
$ok($count($tB, "type = 'guest_stopped'") === 1, 'tenant B switched to suppress: its next transition is silent although tenant A now notifies');
Tenant::run($tA, static fn () => Settings::set(GuestAlerts::SETTING, 'suppress'));

$scanAt($tB, '192.0.2.21', false);
$ok($count($tB, "type = 'ip_offline' AND subject = '192.0.2.21'") === 1, 'a locked (unknown) Virtualizor VPS suppresses nothing');
$scanAt($tB, '192.0.2.22', false);
$trapNote = $notes($tB, "subject = '192.0.2.22'");
$ok(count($trapNote) === 1 && $trapNote[0]['guest_power'] === 'unknown', 'the cross-tenant link alerts normally with power unknown');

$namesA = ['web-agent', 'app-cloudinit', 'dns-ct', 'pve-lab', 'db-noagent', 'edge-ct'];
$namesB = ['b-mail', 'b-locked', 'b-own-name', 'virt-b'];
$leak = static function (array $rows, array $names): array {
    $hits = [];
    foreach ($rows as $n) {
        foreach ($names as $name) {
            if (str_contains($n['title'] . ' ' . $n['message'] . ' ' . $n['guest'], $name)) {
                $hits[] = "{$name} in #{$n['id']}";
            }
        }
    }
    return $hits;
};
$ok(($l = $leak($notes($tB), $namesA)) === [], 'no tenant A guest or server name in tenant B\'s alerts: ' . implode(', ', $l));
$ok(($l = $leak($notes($tA), $namesB)) === [], 'no tenant B guest or server name in tenant A\'s alerts: ' . implode(', ', $l));

// ---------------------------------------------------------------------------------------------
$step('Flap storm: 200 up/down cycles inside the burst window');
$flapId = $mkIp($tB, $sB2, '198.51.100.7', null, null, null);
$before = $count($tB);
$outcomes = [];
for ($i = 0; $i < 200; $i++) {
    $outcomes[] = $pingAt($tB, '198.51.100.7', false, $sB2);
    $outcomes[] = $pingAt($tB, '198.51.100.7', true, $sB2);
}
$ok(count(array_filter($outcomes, static fn ($o) => $o === 'none')) === 0, 'every probe was a transition (400)');
$groups = Tenant::run($tB, static fn () => Notifications::groups(['search' => '198.51.100.7'], 50, 0)[0]);
$ok(count($groups) === 1, 'one group for the address (' . count($groups) . ')');
$grp = $groups[0] ?? [];
$ok(($grp['cycles'] ?? null) === 200, 'its cycle count is 200 (' . ($grp['cycles'] ?? '?') . ')');
$ok(($grp['count'] ?? null) === 400 && ($grp['flaps'] ?? null) === 399, 'its event count is 400 and state changes 399 (' . ($grp['count'] ?? '?') . ', ' . ($grp['flaps'] ?? '?') . ')');
$ok(($grp['items'] ?? 0) <= 3 && $count($tB) - $before === ($grp['items'] ?? -1), 'the 400 events are stored as ' . ($grp['items'] ?? '?') . ' items, not 400');
$ok(($grp['title'] ?? '') === '198.51.100.7 is flapping' && ($grp['flapping'] ?? false) === true && ($grp['state'] ?? '') === 'up', 'the group reads "198.51.100.7 is flapping", currently up');
Tenant::run($tB, static fn () => Notifications::dismissGroup((int) $grp['id']));
$pingAt($tB, '198.51.100.7', false, $sB2);
$g2 = Tenant::run($tB, static fn () => Notifications::group((int) $grp['id']));
$ok($g2['unread'] === 0 && $g2['dismissed'] === true && $g2['cycles'] === 200 && $g2['count'] === 401, 'a dismissed flapping group keeps counting without coming back unread');
[$visible] = Tenant::run($tB, static fn () => Notifications::groups(['search' => '198.51.100.7'], 50, 0));
[$flapping] = Tenant::run($tB, static fn () => Notifications::groups(['flapping' => true], 50, 0));
$ok($visible === [] && in_array((int) $grp['id'], array_column($flapping, 'id'), true), 'hidden from the default list, still found by the flapping filter');
$ok(Tenant::run($tB, Notifications::flappingCount(...)) >= 1, 'the flapping count includes it');

$at = static fn (int $s) => gmdate('Y-m-d H:i:s', time() - 3 * 3600 + $s);
$t0 = $count($tA);
for ($i = 0; $i < 200; $i++) {
    Tenant::run($tA, static fn () => Notifications::create('ping_failed', '203.0.113.9 unreachable', 'x', 'danger', '', 'ping:203.0.113.9', '203.0.113.9', 'down', $at($i * 20)));
    Tenant::run($tA, static fn () => Notifications::create('ping_recovered', '203.0.113.9 back online', 'y', 'success', '', 'ping:203.0.113.9', '203.0.113.9', 'up', $at($i * 20 + 10)));
}
[$gs2] = Tenant::run($tA, static fn () => Notifications::groups(['search' => '203.0.113.9'], 50, 0));
$ok(count($gs2) === 1 && $gs2[0]['cycles'] === 200 && $gs2[0]['count'] === 400, '200 cycles over 66 minutes of event time (inside the 24 h window) are one group of 200 cycles');
$ok($count($tA) - $t0 === 3, 'stored as 3 items');
Tenant::run($tA, static fn () => Notifications::create('ping_failed', '203.0.113.9 unreachable', 'x', 'danger', '', 'ping:203.0.113.9', '203.0.113.9', 'down', gmdate('Y-m-d H:i:s', time() + 25 * 3600)));
[$gs3] = Tenant::run($tA, static fn () => Notifications::groups(['search' => '203.0.113.9'], 50, 0));
$ok(count($gs3) === 2, 'an event after the burst window starts a new group (the window is the only timer)');

// ---------------------------------------------------------------------------------------------
$step('Through the ping monitor\'s scheduler (fake clock): the hold and the flap fold are unchanged');
Tenant::run($tB, static fn () => Settings::set('ping_monitor_enabled', 'true'));
Tenant::run($tB, static fn () => Settings::set(PingMonitor::SETTING, '10'));
$clockNow = 0.0;
$answers = ['192.0.2.20' => false, '198.51.100.7' => true];
$mon = new PingMonitor(
    static function (array $ips) use (&$answers): array {
        return array_map(static fn (string $ip) => ($answers[$ip] ?? false) ? [true, 3] : [false, null], $ips);
    },
    static function () use (&$clockNow): float {
        return $clockNow;
    }
);
$flapBefore = Tenant::run($tB, static fn () => Notifications::group((int) $grp['id']));
$itemsBefore = $count($tB);
$expectedBefore = $count($tB, "type IN ('guest_stopped', 'ip_offline', 'ping_failed') AND subject = '192.0.2.20'");
$ticks = 0;
for ($clockNow = 0.0; $clockNow < 100.0; $clockNow += 5.0) {
    if ($mon->tick()['pinged'] !== []) {
        $ticks++;
        $answers['198.51.100.7'] = !$answers['198.51.100.7'];
    }
}
$flapAfter = Tenant::run($tB, static fn () => Notifications::group((int) $grp['id']));
$ok($ticks === 10, "a 10 s interval over 100 s of fake time is 10 rounds ({$ticks})");
$ok($count($tB, "type IN ('guest_stopped', 'ip_offline', 'ping_failed') AND subject = '192.0.2.20'") === $expectedBefore, 'the stopped guest\'s address stays held: 10 failed scheduled pings raise nothing');
$ok($flapAfter['count'] === $flapBefore['count'] + 10 && $flapAfter['cycles'] === $flapBefore['cycles'] + 5, sprintf('10 scheduled up/down probes fold into the flapping group: count %d→%d, cycles %d→%d', $flapBefore['count'], $flapAfter['count'], $flapBefore['cycles'], $flapAfter['cycles']));
$ok($count($tB) === $itemsBefore, 'with no new notification item');
$ok($flapAfter['dismissed'] === true && $flapAfter['unread'] === 0, 'and the dismissed group stays dismissed and read');
Tenant::run($tB, static fn () => Settings::set('ping_monitor_enabled', 'false'));

// ---------------------------------------------------------------------------------------------
$step('No guest: today\'s behaviour');
$plain = $mkIp($tA, $sA, '192.0.2.99', null, null, null);
$ok($pingAt($tA, '192.0.2.99', false) === 'down' && $pingAt($tA, '192.0.2.99', false) === 'none' && $pingAt($tA, '192.0.2.99', true) === 'up', 'first failure down, repeat nothing, return up');
$n = $notes($tA, "subject = '192.0.2.99'");
$ok(count($n) === 2 && $n[0]['guest'] === null && $n[0]['message'] === '192.0.2.99 failed ping' && $n[1]['message'] === 'Latency: 3ms', 'with the same titles and messages as before, no guest');
$setStatus($tA, $plain, 'in_use');
$scanAt($tA, '192.0.2.99', false);
$off = $notes($tA, "type = 'ip_offline' AND subject = '192.0.2.99'");
$ok(count($off) === 1 && $off[0]['message'] === 'Previously online IP is now unreachable (confidence: 0)' && $off[0]['group_key'] === "scan:subnet:{$sA}:offline", 'the scanner\'s ip_offline is unchanged');

// ---------------------------------------------------------------------------------------------
$step('API: allocation and power next to status; the setting is validated');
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
$http = static function (string $method, string $path, ?array $body = null) use ($base, &$cookie): array {
    $headers = ['Accept: application/json', 'X-Requested-With: XMLHttpRequest'];
    if ($cookie !== null) {
        $headers[] = 'Cookie: ' . $cookie;
    }
    if ($body !== null) {
        $headers[] = 'Content-Type: application/json';
    }
    $resp = @file_get_contents($base . $path, false, stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $body === null ? null : json_encode($body), 'ignore_errors' => true, 'timeout' => 30,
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
$r = $http('POST', '/api/auth/login', ['username' => 'ga-admin', 'password' => PASSWORD]);
$ok($r['status'] === 200, "admin logs in ({$r['status']})") || exit(1);
$r = $http('GET', "/api/ips/{$id20}");
$ok($r['status'] === 200 && $r['json']['allocation'] === 'allocated' && $r['json']['power'] === 'stopped' && $r['json']['status'] === 'free' && $r['json']['guest']['name'] === 'app-cloudinit',
    'GET /api/ips/:id: status free, allocation allocated, power stopped, guest app-cloudinit');
$ok(!array_key_exists('g_state', $r['json'] ?? []), 'the helper columns are not exposed');
$r = $http('GET', "/api/subnets/{$sA}/ips?limit=100");
$byIp = array_column($r['json']['ips'] ?? [], null, 'ip');
$ok(($byIp['192.0.2.10']['power'] ?? null) === 'running' && ($byIp['192.0.2.99']['allocation'] ?? null) === 'free' && ($byIp['192.0.2.20']['guest']['server'] ?? null) === 'pve-lab', 'the subnet IP list carries allocation, power and guest per row');
$r = $http('GET', '/api/ips/all?limit=100');
$ok(in_array('stopped', array_column($r['json']['ips'] ?? [], 'power'), true), 'so does GET /api/ips/all: ' . substr($r['body'], 0, 300));
$r = $http('PUT', '/api/settings', [GuestAlerts::SETTING => 'loud']);
$ok($r['status'] === 400 && str_contains((string) ($r['json']['error'] ?? ''), 'suppress, notify'), 'an unknown mode is refused with 400: ' . $r['body']);
$r = $http('PUT', '/api/settings', [GuestAlerts::SETTING => "notify' OR 1=1 -- "]);
$ok($r['status'] === 400, 'an injection attempt is refused with 400');
$r = $http('PUT', '/api/settings', [GuestAlerts::SETTING => 'notify']);
$ok($r['status'] === 200 && ($r['json'][GuestAlerts::SETTING] ?? null) === 'notify', 'notify is saved and returned');
$r = $http('GET', '/api/notifications/settings');
$ok(($r['json']['guest_stopped_alerts'] ?? null) === 'notify' && ($r['json']['guest_stopped_modes'] ?? null) === GuestAlerts::MODES, 'the notification settings carry the mode');
$ok(Tenant::run($tB, GuestAlerts::mode(...)) === 'suppress', 'tenant B is unaffected');
$r = $http('GET', '/api/notifications?limit=50');
$withGuest = array_values(array_filter($r['json']['groups'] ?? [], static fn ($g) => $g['guest'] !== null));
$ok($withGuest !== [] && isset($withGuest[0]['guest_power']), 'alert groups carry the guest and power they were about');
$r = $http('GET', '/api/notifications?flapping=true');
$ok(($r['json']['pagination']['total'] ?? 0) >= 1 && ($r['json']['flapping_count'] ?? 0) >= 1, 'the flapping filter lists flapping groups');
$r = $http('GET', '/api/notifications?flapping=1%27%20OR%201%3D1');
$ok($r['status'] === 200, 'a hostile flapping value is a plain false');

// ---------------------------------------------------------------------------------------------
$step('Schema: --down 7 removes version 8, an upgrade brings it back');
[$code, $out] = $sh('database/migrate.php --down 7');
$ok($code === 0 && str_contains($out, 'Schema is at version 7'), "--down 7 exited {$code}: " . trim($out));
$cols = static fn () => array_column($q("SELECT CONCAT(TABLE_NAME, '.', COLUMN_NAME) AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME IN ('guest_alert', 'guest', 'guest_power')")->fetchAll(), 'c');
$ok($cols() === [], 'the version 8 columns are gone: ' . implode(', ', $cols()));
$ok((int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` = 'guest_stopped_alerts'")->fetchColumn() === 0, 'and the setting rows');
$ok((int) $q('SELECT COUNT(*) FROM notifications')->fetchColumn() > 0, 'notifications themselves are kept');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && count($cols()) === 3, 'migrating up adds them again');

// ---------------------------------------------------------------------------------------------
fwrite(STDOUT, "\n{$checks} checks, " . count($failures) . " failed\n");
exit($failures ? 1 : 0);
