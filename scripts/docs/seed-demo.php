<?php

declare(strict_types=1);

/*
 * Builds the documentation demo install from scratch: drops and recreates the database named by
 * DB_DATABASE, migrates it, creates the first admin and then fills two made-up tenants through the
 * app's own code (Tenants, FanOut, Exposure, Notifications, Audit) with every row tied to its tenant.
 *
 *   DB_HOST=127.0.0.1 DB_PORT=3306 DB_DATABASE=roxipam_demo DB_USERNAME=root DB_PASSWORD=root \
 *     php scripts/docs/seed-demo.php
 *
 * Refuses to drop a database whose name does not contain "demo" unless DEMO_FORCE=1.
 * Login afterwards: demo-admin / demo-password (every demo user has that password).
 */

$root = dirname(__DIR__, 2);

foreach (['DB_HOST', 'DB_DATABASE', 'DB_USERNAME'] as $k) {
    if ((string) getenv($k) === '') {
        fwrite(STDERR, "seed-demo: export {$k} (and DB_PORT, DB_PASSWORD) first; .env is not used for safety\n");
        exit(2);
    }
}
$dbName = (string) getenv('DB_DATABASE');
if (!str_contains($dbName, 'demo') && getenv('DEMO_FORCE') !== '1') {
    fwrite(STDERR, "seed-demo: refusing to drop '{$dbName}': the name has no 'demo' in it (set DEMO_FORCE=1 to override)\n");
    exit(2);
}
if (!preg_match('/^[A-Za-z0-9_]+$/', $dbName)) {
    fwrite(STDERR, "seed-demo: unusual database name '{$dbName}'\n");
    exit(2);
}

function say(string $msg): void
{
    fwrite(STDOUT, "[seed] {$msg}\n");
}

function run_cli(string $cmd, ?string $stdin = null): void
{
    $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => STDOUT, 2 => STDERR], $pipes, dirname(__DIR__, 2));
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $code = proc_close($proc);
    if ($code !== 0) {
        fwrite(STDERR, "seed-demo: '{$cmd}' failed with exit code {$code}\n");
        exit(1);
    }
}

$pdo = new PDO(
    sprintf('mysql:host=%s;port=%d;charset=utf8mb4', getenv('DB_HOST'), (int) (getenv('DB_PORT') ?: 3306)),
    (string) getenv('DB_USERNAME'),
    (string) getenv('DB_PASSWORD'),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);
$seedStart = gmdate('Y-m-d H:i:s');
$pdo->exec("DROP DATABASE IF EXISTS `{$dbName}`");
$pdo->exec("CREATE DATABASE `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
$pdo = null;
say("recreated database {$dbName}");

foreach (['storage/cache/agent-rate', 'storage/cache/tenant-guard'] as $dir) {
    foreach (glob($root . '/' . $dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
}

$world = require __DIR__ . '/demo/world.php';
$php = escapeshellarg(PHP_BINARY);
run_cli("{$php} database/migrate.php");
run_cli("{$php} bin/create-admin.php demo-admin admin@example.com --org=" . escapeshellarg($world['tenants']['acme']['name']), $world['password'] . "\n");

require $root . '/bootstrap.php';
require __DIR__ . '/demo/lib.php';

use App\Scanner\FanOut;
use App\Scanner\Nodes;
use App\Scanner\NodeInfo;
use App\Support\Audit;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Tenants;
use App\Support\Uuid;
use App\Virtualizor\Client;
use App\Virtualizor\Servers;

Tenant::enterDefault();
$acmeId = Tenant::id();
$admin = Database::get("SELECT id, username FROM users WHERE tenant_id = @tenant AND username = 'demo-admin'");
$adminId = (int) $admin['id'];

/** Moves every timestamp written since $since back by $minutes, so the demo has a believable past. */
function backdate(string $since, int $minutes): void
{
    $cols = [
        'tenants' => ['created_at'],
        'users' => ['created_at', 'last_login_at'],
        'subnets' => ['created_at', 'last_scan_at', 'last_external_scan_at'],
        'ip_addresses' => ['last_seen'],
        'ip_groups' => ['created_at'],
        'scan_jobs' => ['started_at', 'completed_at'],
        'scan_assignments' => ['started_at', 'completed_at', 'updated_at', 'created_at'],
        'scan_observations' => ['observed_at'],
        'scanner_nodes' => ['created_at', 'last_heartbeat_at'],
        'ip_history' => ['created_at'],
        'audit_log' => ['created_at'],
        'notifications' => ['created_at', 'last_event_at'],
        'exposure_findings' => ['first_seen', 'last_seen', 'opened_at', 'resolved_at', 'acked_at', 'accepted_at', 'notified_at'],
        'exposure_ports' => ['checked_at'],
        'exposure_hosts' => ['last_external_at'],
        'exposure_rules' => ['created_at'],
        'ping_targets' => ['created_at'],
        'domains' => ['created_at'],
        'virtualizor_servers' => ['created_at'],
        'virtualizor_vps' => ['first_seen_at'],
    ];
    Tenant::system(static function () use ($cols, $since, $minutes): void {
        foreach ($cols as $table => $list) {
            foreach ($list as $col) {
                Database::run("UPDATE {$table} SET {$col} = {$col} - INTERVAL ? MINUTE WHERE {$col} >= ?", [$minutes, $since]);
            }
        }
    });
}

function db_now(): string
{
    return (string) Tenant::system(static fn () => Database::scalar('SELECT UTC_TIMESTAMP()'));
}

/** Runs one multi-node scan to completion, each node answering from the made-up world. */
function demo_scan(array $world, string $slug, string $target, string $type, array $nodeNames, ?int $userId, string $user, int $phase): int
{
    $nodes = [];
    foreach ($nodeNames as $name) {
        $n = Database::get('SELECT * FROM scanner_nodes WHERE name = ? AND (tenant_id = @tenant OR is_shared = 1) AND deleted_at IS NULL', [$name]);
        $nodes[(int) $n['id']] = $n;
    }
    $job = FanOut::createJob($target, $type, null, array_keys($nodes), $userId);
    Audit::log($userId, $user, 'scan.start', $target, ['scan_type' => $type, 'jobId' => (int) $job['id'],
        'nodes' => array_map(static fn ($n) => ['id' => (int) $n['id'], 'name' => $n['name']], array_values($nodes)), 'consensus' => $job['consensus']]);
    $ips = \App\Scanner\Scanner::resolveTarget($target)['ips'];
    foreach (Nodes::assignmentsOf((int) $job['id'], 'a.*') as $a) {
        Database::run("UPDATE scan_assignments SET status = 'running', started_at = UTC_TIMESTAMP(), progress_text = 'Claimed' WHERE id = ? AND tenant_id = @tenant", [$a['id']]);
        $a = Database::get('SELECT * FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$a['id']]);
        DemoWorld::playAssignment($world, $slug, $nodes[(int) $a['node_id']], $a, $ips, $phase);
    }
    FanOut::finalizeReady();
    $status = Database::scalar('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$job['id']]);
    say("  scan #{$job['id']} {$target} ({$type}, " . implode(', ', $nodeNames) . "): {$status}");
    return (int) $job['id'];
}

function ip_id(string $ip): int
{
    return (int) Database::scalar('SELECT id FROM ip_addresses WHERE tenant_id = @tenant AND ip = ? ORDER BY id LIMIT 1', [$ip]);
}

// ---------------------------------------------------------------- phase 0: setup, a month ago
$t0 = $seedStart;
Tenant::system(static fn () => Database::run("UPDATE tenants SET slug = 'acme' WHERE id = ?", [$acmeId]));
run_cli("{$php} bin/tenant.php create globex " . escapeshellarg($world['tenants']['globex']['name']) . ' --domain ' . escapeshellarg($world['tenants']['globex']['domain']));
run_cli("{$php} bin/tenant.php map " . escapeshellarg($world['tenants']['acme']['domain']) . ' --to acme --primary');
$globexId = (int) Tenant::findBySlug('globex')['id'];
$tenantIds = ['acme' => $acmeId, 'globex' => $globexId];
$tokens = [];

foreach ($tenantIds as $slug => $tid) {
    Tenant::run($tid, static function () use ($world, $slug, $adminId, $admin, &$tokens): void {
        $actor = $slug === 'acme' ? [$adminId, 'demo-admin'] : [null, 'globex-admin'];
        Branding::save($world['tenants'][$slug]['branding']);
        Settings::set('timezone', 'UTC');
        Settings::set('ping_monitor_enabled', $slug === 'acme' ? 'true' : 'false');
        Settings::set('auto_scan_enabled', 'true');
        Settings::set('auto_scan_interval', '24h');

        $subnetIds = [];
        foreach ($world['subnets'][$slug] as [$name, $cidr, $vlan, $desc]) {
            $id = Database::run('INSERT INTO subnets (tenant_id, name, cidr, description, vlan_id) VALUES (@tenant, ?, ?, ?, ?)', [$name, $cidr, $desc, $vlan])->lastInsertRowid;
            foreach (\App\Support\IpUtils::expandCidr($cidr) as $ip) {
                Database::run('INSERT IGNORE INTO ip_addresses (tenant_id, subnet_id, ip) VALUES (@tenant, ?, ?)', [$id, $ip]);
            }
            $subnetIds[$cidr] = (int) $id;
            Audit::log($actor[0], $actor[1], 'subnet.create', $name, ['cidr' => $cidr, 'vlan_id' => $vlan]);
        }
        foreach ($world['pools'][$slug] ?? [] as [$name, $cidr, $desc, $ips]) {
            $id = Database::run('INSERT INTO subnets (tenant_id, name, cidr, description) VALUES (@tenant, ?, ?, ?)', [$name, $cidr, $desc])->lastInsertRowid;
            foreach ($ips as $ip) {
                Database::run("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, status, notes) VALUES (@tenant, ?, ?, 'reserved', 'Held for the cluster migration')", [$id, $ip]);
            }
            Audit::log($actor[0], $actor[1], 'subnet.create', $name, ['cidr' => $cidr, 'vlan_id' => null]);
        }
        foreach ($world['manual'][$slug] ?? [] as $ip => [$status, $hostname, $notes]) {
            $row = Database::get('SELECT * FROM ip_addresses WHERE tenant_id = @tenant AND ip = ? ORDER BY id LIMIT 1', [$ip]);
            Audit::logIpChange((int) $row['id'], $row['status'], $status, null, null, $actor[1], 'Manual edit');
            Database::run('UPDATE ip_addresses SET status = ?, hostname = ?, notes = ? WHERE id = ? AND tenant_id = @tenant', [$status, $hostname, $notes, $row['id']]);
            Audit::log($actor[0], $actor[1], 'ip.update', $ip, ['hostname' => $hostname, 'status' => $status]);
        }

        $groupIds = [];
        foreach ($world['groups'][$slug] ?? [] as [$name, $color, $desc, $ips]) {
            $gid = Database::run('INSERT INTO ip_groups (tenant_id, name, color, description) VALUES (@tenant, ?, ?, ?)', [$name, $color, $desc])->lastInsertRowid;
            $groupIds[$name] = (int) $gid;
            foreach ($ips as $ip) {
                Database::run('INSERT IGNORE INTO ip_group_members (tenant_id, group_id, ip_id) VALUES (@tenant, ?, ?)', [$gid, ip_id($ip)]);
            }
            Audit::log($actor[0], $actor[1], 'group.create', $name);
        }

        foreach ($world['users'][$slug] as [$username, $role, $email, $group]) {
            Database::run(
                'INSERT INTO users (tenant_id, username, password_hash, role, email, group_id, uuid, last_login_at) VALUES (@tenant, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())',
                [$username, password_hash($world['password'], PASSWORD_BCRYPT), $role, $email, $group !== null ? $groupIds[$group] : null, Uuid::v4()]
            );
            Audit::log($actor[0], $actor[1], 'user.create', $username, ['role' => $role]);
        }

        foreach ($world['nodes'][$slug] as [$name, $kind, $allow, $os, $hostname, $shared]) {
            $token = 'rxa_demo_' . bin2hex(random_bytes(16));
            $caps = ['nmap' => '7.94', 'privileged' => true, 'privilege' => 'caps', 'ipv6' => false, 'udp' => true, 'php' => '8.3.6', 'os' => $os, 'hostname' => $hostname];
            $id = Database::run(
                "INSERT INTO scanner_nodes (tenant_id, name, kind, allowed_subnets, transport, token_hash, enabled, capabilities, version, last_heartbeat_at, last_ip, deploy_method, deploy_host, deploy_port, deploy_user, privileged_desired)
                 VALUES (@tenant, ?, ?, ?, 'public', ?, 1, ?, ?, UTC_TIMESTAMP(), ?, 'ssh', ?, 22, 'root', 1)",
                [$name, $kind, json_encode($allow ?? []), hash('sha256', $token), json_encode($caps), NodeInfo::VERSION,
                    $kind === 'external' ? '198.51.100.' . (240 + count($tokens)) : '203.0.113.' . (240 + count($tokens)), $hostname . '.example.net']
            )->lastInsertRowid;
            $tokens[$name] = ['id' => (int) $id, 'token' => $token];
            Audit::log($actor[0], $actor[1], 'scanner.create', $name, ['kind' => $kind, 'allowed_subnets' => $allow ?? []]);
        }
        if ($slug === 'acme') {
            Database::run(
                "UPDATE scanner_nodes SET capabilities = ?, version = ?, last_heartbeat_at = UTC_TIMESTAMP() WHERE tenant_id = @tenant AND is_local = 1",
                [json_encode(['nmap' => '7.94', 'privileged' => true, 'privilege' => 'root', 'ipv6' => false, 'udp' => true, 'php' => '8.3.6', 'os' => 'Linux 6.8.0-45-generic x86_64', 'hostname' => 'ipam']), NodeInfo::VERSION]
            );
            Database::run(
                "INSERT INTO exposure_rules (tenant_id, scope, ip, port_from, port_to, action, severity, label, note, created_by)
                 VALUES (@tenant, 'ip', '192.0.2.5', 22, 22, 'allow', 'warn', 'SSH', 'Bastion host: key-only SSH by design', ?)",
                [$adminId]
            );
            Audit::log($adminId, 'demo-admin', 'exposure.rule_create', '192.0.2.5:22', ['action' => 'allow']);
            Database::run(
                "INSERT INTO exposure_rules (tenant_id, scope, subnet_id, port_from, port_to, action, severity, label, note, created_by)
                 VALUES (@tenant, 'subnet', ?, 25565, 25565, 'allow', 'warn', 'Minecraft', 'Game servers are meant to be public', ?)",
                [$subnetIds['198.51.100.0/24'], $adminId]
            );
            Database::run("INSERT INTO custom_ports (tenant_id, port, service, product) VALUES (@tenant, '25565', 'minecraft', 'Minecraft Java')");
        }
        foreach ($world['tags'][$slug] ?? [] as $tag => $ips) {
            $tagId = (int) Database::scalar('SELECT id FROM tags WHERE tenant_id = @tenant AND name = ?', [$tag]);
            foreach ($ips as $ip) {
                Database::run('INSERT IGNORE INTO ip_tags (tenant_id, ip_id, tag_id) VALUES (@tenant, ?, ?)', [ip_id($ip), $tagId]);
            }
        }
        foreach ($world['ping'][$slug] ?? [] as $ip) {
            Database::run('INSERT INTO ping_targets (tenant_id, ip_id, interval_ms) VALUES (@tenant, ?, 60000)', [ip_id($ip)]);
        }
    });
}
run_cli("{$php} bin/tenant.php node share edge-ams-1");
backdate($t0, 60 * 24 * 30);
say('tenants, users, subnets, groups, tags and scanner nodes created');

// ---------------------------------------------------------------- scan history
$phases = [
    [1, 60 * 24 * 8, [['acme', '198.51.100.0/24', 'deep', ['local', 'edge-ams-1', 'edge-nyc-1'], 'ops-alice']]],
    [1, 60 * 24 * 6, [['acme', '203.0.113.0/24', 'standard', ['local', 'lab-pi'], 'ops-alice'], ['globex', '203.0.113.64/26', 'standard', ['globex-office'], 'globex-admin']]],
    [2, 60 * 24 * 2, [['acme', '198.51.100.0/24', 'deep', ['local', 'edge-ams-1', 'edge-nyc-1'], 'demo-admin']]],
    [2, 60 * 26, [['globex', '192.0.2.128/25', 'standard', ['edge-ams-1'], 'globex-admin']]],
    [3, 60 * 5, [['acme', '192.0.2.0/24', 'standard', ['local', 'edge-ams-1', 'edge-nyc-1'], 'demo-admin']]],
    [3, 50, [['acme', '203.0.113.0/24', 'quick', ['local', 'lab-pi'], 'ops-alice']]],
];
$lastJob = [];
foreach ($phases as [$phase, $ago, $scans]) {
    $t = db_now();
    foreach ($scans as [$slug, $target, $type, $nodes, $user]) {
        Tenant::run($tenantIds[$slug], static function () use ($world, $slug, $target, $type, $nodes, $user, $phase, &$lastJob): void {
            $uid = Database::scalar('SELECT id FROM users WHERE tenant_id = @tenant AND username = ?', [$user]);
            $lastJob[$target] = demo_scan($world, $slug, $target, $type, $nodes, $uid !== null ? (int) $uid : null, $user, $phase);
        });
    }
    backdate($t, $ago);
}

Tenant::system(static function (): void {
    Database::run('UPDATE scan_assignments SET started_at = completed_at - INTERVAL (40 + (id * 37) % 90) SECOND, created_at = completed_at - INTERVAL (44 + (id * 37) % 90) SECOND, updated_at = completed_at');
    Database::run("UPDATE exposure_findings SET evidence = JSON_SET(evidence, '$.checked_at', DATE_FORMAT(COALESCE(resolved_at, last_seen), '%Y-%m-%d %H:%i:%s')) WHERE evidence IS NOT NULL AND JSON_VALID(evidence)");
    Database::run('UPDATE scan_jobs j SET started_at = (SELECT MIN(a.created_at) FROM scan_assignments a WHERE a.job_id = j.id) WHERE j.multi_node = 1');
});

// ---------------------------------------------------------------- recent activity
$t = db_now();
Tenant::run($acmeId, static function () use ($world, $adminId): void {
    $alice = (int) Database::scalar("SELECT id FROM users WHERE tenant_id = @tenant AND username = 'ops-alice'");
    $finding = static fn (string $ip, int $port) => Database::get('SELECT * FROM exposure_findings WHERE tenant_id = @tenant AND ip = ? AND port = ? ORDER BY id DESC LIMIT 1', [$ip, $port]);

    $ssh = $finding('198.51.100.10', 22);
    if ($ssh) {
        $reason = 'Customer manages their own firewall; SSH is key-only';
        Database::run("UPDATE exposure_findings SET state = 'accepted', accepted_by = ?, accepted_at = UTC_TIMESTAMP() - INTERVAL 26 HOUR, accept_reason = ?, accepted_fps = service_fps WHERE id = ? AND tenant_id = @tenant", [$adminId, $reason, $ssh['id']]);
        Audit::log($adminId, 'demo-admin', 'exposure.accept', '198.51.100.10:22', ['finding' => (int) $ssh['id'], 'kind' => $ssh['kind'], 'reason' => $reason]);
    }
    $rdp = $finding('198.51.100.12', 3389);
    if ($rdp) {
        $note = 'Asked the customer to put RDP behind their VPN (ticket 4411)';
        Database::run('UPDATE exposure_findings SET acked_by = ?, acked_at = UTC_TIMESTAMP() - INTERVAL 3 HOUR, ack_note = ? WHERE id = ? AND tenant_id = @tenant', [$alice, $note, $rdp['id']]);
        Audit::log($alice, 'ops-alice', 'exposure.acknowledge', '198.51.100.12:3389', ['finding' => (int) $rdp['id'], 'note' => $note]);
    }

    $notes = [
        '192.0.2.10' => 'Primary web node. Deploys via CI, do not edit by hand.',
        '198.51.100.23' => 'Legacy MySQL for the old billing app. Migration to pg-01 planned for Q1.',
        '198.51.100.40' => 'Customer control panel. Admin UI on 8443 added by the panel upgrade.',
    ];
    foreach ($notes as $ip => $note) {
        Database::run('UPDATE ip_addresses SET notes = ? WHERE tenant_id = @tenant AND ip = ?', [$note, $ip]);
        Audit::log($adminId, 'demo-admin', 'ip.update', $ip, ['notes' => true]);
    }

    // Virtualizor: one made-up server with synced VPS rows linked to their IPs.
    $v = $world['virtualizor']['acme'];
    $sid = (int) Database::run("INSERT INTO virtualizor_servers (tenant_id, source, name, host, created_by) VALUES (@tenant, 'ui', ?, ?, ?)", [$v['name'], $v['host'], $adminId])->lastInsertRowid;
    if (\App\Deploy\Credentials::key() !== null) {
        Database::run('UPDATE virtualizor_servers SET credentials = ? WHERE id = ? AND tenant_id = @tenant', [Servers::seal($sid, $v['host'], 'demo-api-key-not-real', 'demo-api-pass-not-real'), $sid]);
    }
    Database::run(
        "UPDATE virtualizor_servers SET last_sync_at = UTC_TIMESTAMP() - INTERVAL 12 MINUTE, last_success_at = UTC_TIMESTAMP() - INTERVAL 12 MINUTE, last_sync_status = 'ok', last_sync_summary = ?, vps_count = ? WHERE id = ? AND tenant_id = @tenant",
        [json_encode(['vps' => count($v['vps']), 'linked' => count($v['vps']), 'orphaned' => 0]), count($v['vps']), $sid]
    );
    foreach ($v['vps'] as $i => [$vpsid, $vname, $hostname, $ip, $state, $osName, $plan, $ram, $cores, $disk]) {
        Database::run(
            "INSERT INTO virtualizor_vps (tenant_id, server_id, vpsid, vps_name, hostname, state, virt, os_name, os_distro, plan_name, ram_mb, cores, disk_gb,
                bandwidth_limit_gb, bandwidth_used_gb, owner_email, mac, ipv4, ipv6, cpu_percent, ram_used_mb, disk_used_gb, net_in, net_out, usage_at, last_synced_at)
             VALUES (@tenant, ?, ?, ?, ?, ?, 'kvm', ?, ?, ?, ?, ?, ?, 2000, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, UTC_TIMESTAMP() - INTERVAL 3 MINUTE, UTC_TIMESTAMP() - INTERVAL 12 MINUTE)",
            [$sid, $vpsid, $vname, $hostname, $state, $osName, strtolower(strtok($osName, ' ')), $plan, $ram, $cores, $disk,
                round(120 + $i * 37.5, 2), $i % 3 === 0 ? 'it@initech.example.net' : "customer{$vpsid}@example.net",
                sprintf('52:54:00:%02x:%02x:%02x', $i, 0x10 + $i, 0x20 + $i), json_encode([$ip]),
                $state === 'running' ? 3.5 + $i * 4.25 : 0, $state === 'running' ? (int) ($ram * (0.35 + $i * 0.05)) : 0, round($disk * (0.2 + $i * 0.07), 2),
                $state === 'running' ? 1800000 + $i * 350000 : 0, $state === 'running' ? 950000 + $i * 210000 : 0]
        );
        Database::run(
            'UPDATE ip_addresses SET vmid = ?, vname = ?, vserver = ?, virt_server_id = ?, virtualizor_link = ? WHERE tenant_id = @tenant AND ip = ?',
            [$vpsid, $vname, $v['name'], $sid, Client::manageUrl($v['host'], $vpsid), $ip]
        );
    }
    Settings::set('virtualizor_last_sync', gmdate('c', time() - 720));
    Settings::set('virtualizor_last_result', (string) json_encode(['ok' => true, 'servers' => 1, 'vps' => count($v['vps'])]));
    Notifications::create('virtualizor', "Virtualizor sync: {$v['name']} back to normal", 'The API answered again after 2 failed syncs.', 'success', '/virtualizor');

    // Ping monitor history: a day of 5-minute samples, with one outage on the legacy database.
    foreach (Database::all('SELECT pt.ip_id, ia.ip FROM ping_targets pt JOIN ip_addresses ia ON ia.id = pt.ip_id AND ia.tenant_id = pt.tenant_id WHERE pt.tenant_id = @tenant') as $pt) {
        $base = 3 + abs(crc32($pt['ip'])) % 25;
        for ($m = 24 * 60; $m >= 0; $m -= 5) {
            $down = $pt['ip'] === '198.51.100.23' && $m <= 190 && $m >= 165;
            $lat = $down ? null : $base + (int) round(4 * sin($m / 70) + (abs(crc32($pt['ip'] . $m)) % 5));
            Database::run('INSERT INTO ping_history (tenant_id, ip_id, latency, reachable, checked_at) VALUES (@tenant, ?, ?, ?, UTC_TIMESTAMP() - INTERVAL ? MINUTE)', [$pt['ip_id'], $lat, $down ? 0 : 1, $m]);
        }
    }
    $db = ip_id('198.51.100.23');
    Notifications::create('ping_failed', '198.51.100.23 unreachable', 'db-legacy.example.net failed ping', 'danger', "/ip/detail?id={$db}", 'ping:198.51.100.23', '198.51.100.23', 'down', gmdate('Y-m-d H:i:s', time() - 190 * 60));
    Notifications::create('ping_recovered', '198.51.100.23 back online', 'Latency: 19ms', 'success', "/ip/detail?id={$db}", 'ping:198.51.100.23', '198.51.100.23', 'up', gmdate('Y-m-d H:i:s', time() - 160 * 60));
    Audit::log($adminId, 'demo-admin', 'auth.login', 'demo-admin', ['via' => 'password']);
});

Tenant::system(static function (): void {
    Database::run('UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() WHERE deleted_at IS NULL');
});
Tenant::system(static function (): void {
    $occ = array_map('intval', array_column(Database::all('SELECT DISTINCT occurrence_id FROM notifications WHERE occurrence_id IS NOT NULL'), 'occurrence_id'));
    foreach ($occ as $o) {
        $tid = (int) Database::scalar('SELECT tenant_id FROM notifications WHERE occurrence_id = ? LIMIT 1', [$o]);
        Tenant::run($tid, static fn () => Notifications::refresh($o));
    }
});

$tokenFile = $root . '/storage/cache/demo-agent-tokens.json';
file_put_contents($tokenFile, json_encode($tokens, JSON_PRETTY_PRINT));
@chmod($tokenFile, 0600);

$counts = Tenant::system(static fn () => [
    'subnets' => Database::scalar('SELECT COUNT(*) FROM subnets'),
    'used IPs' => Database::scalar("SELECT COUNT(*) FROM ip_addresses WHERE status = 'in_use'"),
    'scans' => Database::scalar('SELECT COUNT(*) FROM scan_jobs'),
    'findings' => Database::scalar('SELECT COUNT(*) FROM exposure_findings'),
    'notifications' => Database::scalar('SELECT COUNT(*) FROM notifications'),
    'audit entries' => Database::scalar('SELECT COUNT(*) FROM audit_log'),
]);
say('done: ' . implode(', ', array_map(static fn ($k, $v) => "{$v} {$k}", array_keys($counts), $counts)));
say("log in as demo-admin / {$world['password']}");
