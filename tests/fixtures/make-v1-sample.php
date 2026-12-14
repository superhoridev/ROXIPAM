<?php

declare(strict_types=1);

/*
 * Builds tests/fixtures/v1-sample.sql: a synthetic schema-version-1 database shaped like a
 * real install (two custom pools, a branded second domain, a client with a group, five nodes,
 * Virtualizor servers and VPS, findings, ping history, notifications and audit rows). Every
 * address is from the TEST-NET ranges and every name is made up; no live data.
 *
 * Virt-2 is a server added in the UI: its API key/pass are sealed under FIXTURE_DEPLOY_KEY (the
 * DEPLOY_SECRET_KEY the checks run with). Virt-1 is a server from the .env era (source 'env',
 * env_slot 1, no stored credentials), which schema version 6 turns into a server without
 * credentials. It is written as a UI row first and switched by --env-row after the second
 * migrate.php run, so the v1 release (which drops .env rows whose slot is not configured) keeps it.
 *
 * Run it against a database that the release before tenancy (1f7ac64, in the ROXIPAM-private
 * archive) has just migrated, then dump it:
 *
 *   git worktree add /tmp/v1 1f7ac64 && (cd /tmp/v1 && composer install)
 *   DB_DATABASE=v1sample php /tmp/v1/database/migrate.php
 *   DB_DATABASE=v1sample php tests/fixtures/make-v1-sample.php
 *   DB_DATABASE=v1sample php /tmp/v1/database/migrate.php    # notification groups
 *   DB_DATABASE=v1sample php tests/fixtures/make-v1-sample.php --env-row
 *   mariadb-dump --skip-dump-date --skip-comments v1sample > tests/fixtures/v1-sample.sql
 */

$pdo = new PDO(
    sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', getenv('DB_HOST') ?: '127.0.0.1', getenv('DB_PORT') ?: '3306', getenv('DB_DATABASE') ?: 'v1sample'),
    getenv('DB_USERNAME') ?: 'root',
    getenv('DB_PASSWORD') ?: '',
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
);
$pdo->exec("SET time_zone = '+00:00'");

/** base64 of 32 bytes; a test value, not a secret. */
const FIXTURE_DEPLOY_KEY = 'cm94aXBhbS12MS1maXh0dXJlLW5vdC1hLXNlY3JldCE=';

if (in_array('--env-row', $argv, true)) {
    $pdo->exec("UPDATE virtualizor_servers SET source = 'env', env_slot = 1, credentials = NULL, created_by = NULL WHERE name = 'Virt-1'");
    echo "Virt-1 is now .env slot 1\n";
    exit(0);
}
if ((int) $pdo->query("SELECT value FROM schema_meta WHERE name = 'version'")->fetchColumn() !== 1
    || (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() !== 0) {
    fwrite(STDERR, "expects a freshly migrated schema-version-1 database with no users\n");
    exit(1);
}

mt_srand(20261210);
$base = strtotime('2026-12-01 00:00:00 UTC');
$at = static fn (int $offset): string => gmdate('Y-m-d H:i:s', $base + $offset);
$pick = static fn (array $a) => $a[mt_rand(0, count($a) - 1)];
$ins = static function (string $table, array $row) use ($pdo): int {
    $cols = implode(', ', array_map(static fn ($c) => "`{$c}`", array_keys($row)));
    $marks = implode(', ', array_fill(0, count($row), '?'));
    $pdo->prepare("INSERT INTO `{$table}` ({$cols}) VALUES ({$marks})")->execute(array_values($row));
    return (int) $pdo->lastInsertId();
};
$set = static function (string $key, string $value) use ($pdo): void {
    $pdo->prepare('INSERT INTO settings (`key`, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$key, $value]);
};

$pdo->beginTransaction();

foreach ([
    'max_concurrent_scans' => '30', 'timezone' => 'Europe/Bucharest', 'auto_scan_enabled' => 'true',
    'auto_scan_interval' => '24h', 'auto_scan_time' => '03:00', 'ping_monitor_enabled' => 'true',
    'ripe_atlas_api_key' => 'fixture-atlas-key-not-real', 'site_url' => 'https://ipam.example.com',
    'notify_group_window_hours' => '24', 'notify_dedupe_minutes' => '{"ping_failed":30}',
    'virtualizor_sync_interval' => '15', 'virtualizor_stale_policy' => 'orphan',
    'virtualizor_last_sync' => $at(86000), 'virtualizor_last_result' => '{"ok":true,"servers":2,"vps":32}',
    'virtualizor_sync_started_at' => $at(85990),
] as $k => $v) {
    $set($k, $v);
}

$set('branding_site_name', 'ROXIPAM');
$set('branding_footer_text', 'Example Org');
$set('branding_tagline', 'Network Manager');
$set('branding_login_subtitle', 'Self-hosted IP Address Management');
$set('branding_primary_color', '#ff2bd6');
$set('branding_logo_file', '');
$set('branding_favicon_file', '');
$acme = [
    'site_name' => 'Acme IPAM', 'tagline' => 'Hosting Network', 'primary_color' => '#2f7bff', 'accent_color' => '#18c29c',
    'color_magenta' => '#2f7bff', 'color_cyan' => '#5cd6ff', 'color_amber' => '#ffb547', 'color_pink' => '#9fb8ff',
    'color_green' => '#3ddc97', 'color_red' => '#ff5c7a', 'color_yellow' => '#ffd166', 'color_bg' => '#070b14',
    'color_bg2' => '#0b1120', 'color_surface' => '#111a2e', 'color_surface2' => '#17223a', 'color_text' => '#eef3ff',
    'color_text_dim' => '#9aa8c7', 'login_subtitle' => 'Acme address management', 'footer_text' => 'ACME',
    'logo_file' => 'ipam.acme.example-logo.png', 'favicon_file' => 'ipam.acme.example-favicon.ico',
];
foreach ($acme as $k => $v) {
    $set("branding_d_ipam.acme.example_{$k}", $v);
}

$ins('domains', ['domain' => 'ipam.example.com', 'is_primary' => 1, 'created_at' => $at(100)]);
$ins('domains', ['domain' => 'ipam.acme.example', 'is_primary' => 0, 'created_at' => $at(200)]);

$colo = $ins('ip_groups', ['name' => '#COLO-01', 'color' => '#ff8a55', 'description' => 'Colocation customer 01', 'created_at' => $at(300)]);
$acmeGroup = $ins('ip_groups', ['name' => 'ACME', 'color' => '#4de1ff', 'description' => 'Acme hosting', 'created_at' => $at(310)]);

$hash = password_hash('fixture-password', PASSWORD_BCRYPT, ['cost' => 4]);
$users = [];
foreach ([
    ['alice', 'admin', 'alice@example.test', null], ['admin', 'admin', null, null],
    ['bob@example.test', 'admin', 'bob@example.test', null], ['test', 'viewer', null, null],
    ['client-co', 'client', 'colo@example.test', $colo],
] as $i => [$name, $role, $email, $group]) {
    $users[$name] = $ins('users', [
        'username' => $name, 'password_hash' => $hash, 'role' => $role, 'email' => $email, 'group_id' => $group,
        'created_at' => $at(400 + $i), 'last_login_at' => $at(80000 + $i * 60),
    ]);
}
$ins('api_keys', ['name' => 'monitoring', 'key_hash' => hash('sha256', 'rxk_fixture_key'), 'prefix' => 'rxk_fixt', 'user_id' => $users['alice'], 'created_at' => $at(500)]);

$ins('roles', ['name' => 'noc', 'label' => 'NOC', 'is_system' => 0, 'created_at' => $at(600)]);
$resources = ['ips', 'subnets', 'scans', 'dashboard', 'notifications', 'groups', 'tags', 'history', 'audit', 'ping', 'tools', 'exposure', 'scanners', 'virtualizor', 'settings'];
foreach (['operator', 'viewer', 'noc'] as $role) {
    foreach ($resources as $res) {
        foreach (['read', 'write'] as $action) {
            $ins('role_permissions', ['role' => $role, 'resource' => $res, 'action' => $action, 'allowed' => (int) ($action === 'read' || $role === 'operator')]);
        }
    }
}

$tagIds = array_map('intval', array_column($pdo->query('SELECT id FROM tags ORDER BY id')->fetchAll(PDO::FETCH_ASSOC), 'id'));
foreach ([['linux', '#10b981'], ['windows', '#10b981'], ['colo', '#ff8a55'], ['vps', '#4de1ff'], ['router', '#ffcf5c'], ['customer', '#ff8df2'], ['legacy', '#b79dbb']] as $i => [$n, $c]) {
    $tagIds[] = $ins('tags', ['name' => $n, 'color' => $c]);
}
foreach ([['2222', 'ssh-alt', 'OpenSSH'], ['8443', 'https-alt', 'nginx'], ['9100', 'node-exporter', 'Prometheus'], ['25565', 'minecraft', 'Minecraft'], ['27015', 'srcds', 'Source Dedicated Server'], ['5900', 'vnc', 'VNC']] as $i => [$port, $svc, $prod]) {
    $ins('custom_ports', ['port' => $port, 'service' => $svc, 'product' => $prod, 'created_at' => $at(700 + $i)]);
}

$pools = [
    ['Pool 203.0.113.x', 'custom:1733097600_1', '203.0.113.', 19],
    ['Pool 198.51.100.x', 'custom:1733097600_2', '198.51.100.', 61],
];
$ips = [];
$subnets = [];
foreach ($pools as $pi => [$name, $cidr, $prefix, $count]) {
    $subnetId = $ins('subnets', [
        'name' => $name, 'cidr' => $cidr, 'description' => 'Custom pool', 'vlan_id' => $pi ? 120 : null,
        'created_at' => $at(1000 + $pi), 'last_scan_at' => $at(85000 + $pi * 100),
        'auto_scan_nodes' => $pi ? '[2,3]' : null, 'auto_scan_external' => $pi, 'last_external_scan_at' => $pi ? $at(84000) : null,
    ]);
    $subnets[] = $subnetId;
    for ($i = 1; $i <= $count; $i++) {
        $status = $pick(['online', 'online', 'online', 'offline', 'free', 'reserved']);
        $vps = $pi === 1 && $i <= 32;
        $ips[] = [$subnetId, $ins('ip_addresses', [
            'subnet_id' => $subnetId, 'ip' => $prefix . ($i + 9), 'hostname' => $status === 'free' ? '' : "host{$pi}-{$i}.example.test",
            'status' => $status, 'os' => $pick(['Linux', 'Linux', 'Windows', 'unknown']),
            'last_seen' => $status === 'online' ? $at(85500 + $i) : null, 'notes' => $i % 7 === 0 ? "rack {$i}" : null,
            'open_ports' => $status === 'online' ? json_encode([['port' => 22, 'service' => 'ssh'], ['port' => 443, 'service' => 'https']]) : null,
            'latency' => $status === 'online' ? mt_rand(1, 40) : null, 'scan_reason' => $status === 'online' ? 'echo-reply' : null,
            'virtualizor_link' => $vps ? "https://virt1.example.test:4085/index.php?act=managevps&vpsid=" . (100 + $i) : null,
            'vmid' => $vps ? (string) (100 + $i) : null, 'vname' => $vps ? "v10{$i}" : null, 'vserver' => $vps ? ($i % 2 ? 'Virt-1' : 'Virt-2') : null,
        ]), $prefix . ($i + 9)];
    }
}

foreach ($ips as $n => [$subnetId, $ipId]) {
    if ($n < 13) {
        $ins('ip_group_members', ['group_id' => $n < 6 ? $colo : $acmeGroup, 'ip_id' => $ipId]);
    }
    if ($n % 3 === 0) {
        $ins('ip_tags', ['ip_id' => $ipId, 'tag_id' => $tagIds[$n % count($tagIds)]]);
    }
}
for ($h = 0; $h < 1800; $h++) {
    [, $ipId] = $ips[$h % count($ips)];
    $old = $pick(['online', 'offline', 'free', null]);
    $ins('ip_history', [
        'ip_id' => $ipId, 'old_status' => $old, 'new_status' => $pick(['online', 'offline']), 'old_os' => 'unknown', 'new_os' => $pick(['Linux', 'Windows']),
        'changed_by' => $pick(['scanner', 'alice', 'virtualizor-sync']), 'details' => $h % 5 ? '' : 'status changed by scan', 'created_at' => $at(2000 + $h * 40),
    ]);
}

$nodes = ['local' => (int) $pdo->query("SELECT id FROM scanner_nodes WHERE name = 'local'")->fetchColumn()];
$pdo->exec("UPDATE scanner_nodes SET version = '1.3.1', last_heartbeat_at = '" . $at(86300) . "', capabilities = '{\"nmap\":true}' WHERE name = 'local'");
foreach (['edge-1', 'edge-2', 'edge-3', 'edge-4'] as $i => $name) {
    $nodes[$name] = $ins('scanner_nodes', [
        'name' => $name, 'is_local' => 0, 'token_hash' => hash('sha256', "fixture-token-{$name}"), 'enabled' => 1, 'kind' => 'internal',
        'allowed_subnets' => '["198.51.100.0/24","203.0.113.0/24"]', 'capabilities' => '{"nmap":true,"privileged":' . ($i % 2 ? 'true' : 'false') . '}',
        'version' => '1.3.1', 'last_heartbeat_at' => $at(86200 + $i), 'last_ip' => '192.0.2.' . (10 + $i), 'created_at' => $at(3000 + $i),
        'transport' => 'tailnet', 'server_url' => 'http://ipam.tailnet.example:8080', 'deploy_method' => 'ssh', 'deploy_host' => "{$name}.example.test",
        'deploy_port' => 22, 'deploy_user' => 'root', 'privileged_desired' => $i % 2, 'network' => '{"interfaces":[]}', 'network_at' => $at(86000),
        'public_addresses' => '["192.0.2.' . (10 + $i) . '"]',
    ]);
    $ins('scanner_deploys', [
        'node_id' => $nodes[$name], 'method' => 'ssh', 'host' => "{$name}.example.test", 'username' => 'root', 'server_url' => 'http://ipam.tailnet.example:8080',
        'status' => 'succeeded', 'step' => 'done', 'progress' => 100, 'log' => "connected\ninstalled agent 1.3.1\n", 'host_key_type' => 'ssh-ed25519',
        'host_key_fingerprint' => 'SHA256:fixture' . $i, 'remember' => 0, 'privileged' => $i % 2, 'created_by' => $users['alice'], 'created_by_name' => 'alice',
        'created_at' => $at(3100 + $i), 'started_at' => $at(3101 + $i), 'finished_at' => $at(3200 + $i), 'updated_at' => $at(3200 + $i),
    ]);
}
$ins('scanner_perspectives', ['node_id' => $nodes['edge-1'], 'subnet_id' => $subnets[1], 'perspective' => 'internal', 'updated_by' => $users['alice'], 'updated_at' => $at(3300)]);
$ins('scanner_ip_perspectives', ['node_id' => $nodes['edge-3'], 'ip' => '198.51.100.20', 'perspective' => 'external', 'updated_by' => $users['alice'], 'updated_at' => $at(3301)]);

$summary = static function (int $n) use ($pick): string {
    $hosts = [];
    for ($i = 0; $i < 12; $i++) {
        $hosts[] = ['ip' => '198.51.100.' . (10 + ($n + $i) % 61), 'status' => $pick(['online', 'offline']), 'ports' => [22, 80, 443], 'os' => 'Linux', 'latency' => mt_rand(1, 50)];
    }
    return json_encode(['hosts' => $hosts, 'up' => 9, 'down' => 3], JSON_UNESCAPED_SLASHES);
};
for ($j = 0; $j < 120; $j++) {
    $multi = $j % 4 === 0;
    $target = $j % 2 ? $pools[1][1] : '203.0.113.' . (10 + $j % 19);
    $jobId = $ins('scan_jobs', [
        'target' => $target, 'scan_type' => $pick(['quick', 'standard', 'deep']), 'status' => $j === 119 ? 'failed' : 'completed', 'progress' => 100,
        'progress_text' => 'Done', 'started_at' => $at(4000 + $j * 600), 'completed_at' => $at(4100 + $j * 600),
        'created_by' => $j % 3 ? $users['alice'] : null, 'error_message' => $j === 119 ? 'nmap exited with 1' : null,
        'scan_params' => '{"ports":"top-1000"}', 'result_summary' => $summary($j), 'multi_node' => (int) $multi, 'consensus' => $multi ? 'majority' : null,
    ]);
    if ($multi) {
        foreach (['edge-1', 'edge-2'] as $k => $node) {
            $aId = $ins('scan_assignments', [
                'job_id' => $jobId, 'node_id' => $nodes[$node], 'status' => 'completed', 'progress' => 100, 'progress_text' => 'Done', 'ips_done' => 2, 'ips_total' => 2,
                'started_at' => $at(4000 + $j * 600), 'completed_at' => $at(4090 + $j * 600), 'updated_at' => $at(4090 + $j * 600),
                'nmap_output' => '<nmaprun/>', 'created_at' => $at(4000 + $j * 600),
            ]);
            foreach (['198.51.100.10', '198.51.100.11'] as $ip) {
                $ins('scan_observations', [
                    'job_id' => $jobId, 'assignment_id' => $aId, 'node_id' => $nodes[$node], 'ip' => $ip, 'status' => 'up', 'hostname' => '',
                    'ports' => '[{"port":22}]', 'latency' => 3 + $k, 'os' => 'Linux', 'reason' => 'syn-ack', 'confidence' => '{"score":0.9}', 'observed_at' => $at(4080 + $j * 600),
                ]);
            }
        }
    }
}

for ($t = 0; $t < 20; $t++) {
    $ins('ping_targets', ['ip_id' => $ips[20 + $t][1], 'enabled' => 1, 'interval_ms' => 60000, 'created_at' => $at(5000 + $t)]);
}
for ($p = 0; $p < 3000; $p++) {
    $up = mt_rand(0, 19) > 0;
    $ins('ping_history', ['ip_id' => $ips[20 + $p % 20][1], 'latency' => $up ? mt_rand(1, 60) : null, 'reachable' => (int) $up, 'checked_at' => $at(6000 + intdiv($p, 20) * 30)]);
}

$fi = 0;
foreach ($ips as $n => [$subnetId, $ipId, $ip]) {
    foreach ([[22, 'ssh', 'OpenSSH 9.6'], [3306, 'mysql', 'MariaDB'], [3389, 'ms-wbt-server', 'RDP']] as [$port, $svc, $banner]) {
        if ($fi >= 66 || ($n + $port) % 3 !== 0) {
            continue;
        }
        $state = $pick(['open', 'open', 'acknowledged', 'accepted', 'resolved']);
        $ins('exposure_findings', [
            'ip' => $ip, 'proto' => 'tcp', 'port' => $port, 'kind' => $port === 22 ? 'service' : 'sensitive', 'subnet_id' => $subnetId, 'state' => $state,
            'severity' => $port === 22 ? 'warn' : 'alert', 'confidence' => 'service', 'label' => strtoupper($svc), 'service' => $svc, 'banner' => $banner,
            'service_fps' => '["' . substr(sha1($banner), 0, 12) . '"]', 'evidence' => '{"nodes":["edge-3"],"external":true}', 'first_seen' => $at(7000 + $fi),
            'last_seen' => $at(80000 + $fi), 'opened_at' => $at(7000 + $fi), 'resolved_at' => $state === 'resolved' ? $at(81000) : null, 'last_job_id' => 1 + $fi % 120,
            'acked_by' => $state === 'acknowledged' ? $users['alice'] : null, 'acked_at' => $state === 'acknowledged' ? $at(82000) : null,
            'ack_note' => $state === 'acknowledged' ? 'known' : null, 'accepted_by' => $state === 'accepted' ? $users['alice'] : null,
            'accepted_at' => $state === 'accepted' ? $at(83000) : null, 'accept_reason' => $state === 'accepted' ? 'customer service' : null,
            'accepted_fps' => $state === 'accepted' ? '["' . substr(sha1($banner), 0, 12) . '"]' : null, 'notified_at' => $at(7001 + $fi),
        ]);
        $ins('exposure_ports', ['ip' => $ip, 'proto' => 'tcp', 'port' => $port, 'ext_open' => 1, 'ext_nodes' => '["edge-3"]', 'checked_at' => $at(80000 + $fi), 'job_id' => 1 + $fi % 120]);
        $fi++;
    }
    if ($n % 4 === 0) {
        $ins('exposure_hosts', ['ip' => $ip, 'covered' => '{"tcp":"top-1000"}', 'last_external_at' => $at(80000 + $n), 'last_job_id' => 1 + $n % 120]);
    }
}
$ins('exposure_rules', ['scope' => 'subnet', 'subnet_id' => $subnets[1], 'ip' => null, 'port_from' => 8443, 'port_to' => 8443, 'action' => 'ignore', 'severity' => 'warn', 'label' => 'Panel', 'note' => 'expected', 'created_by' => $users['alice'], 'created_at' => $at(8000)]);
$ins('exposure_rules', ['scope' => 'ip', 'subnet_id' => null, 'ip' => '203.0.113.12', 'port_from' => 3306, 'port_to' => 3306, 'action' => 'sensitive', 'severity' => 'alert', 'label' => 'DB', 'note' => '', 'created_by' => $users['admin'], 'created_at' => $at(8001)]);

$servers = [];
foreach ([['Virt-1', 'virt1.example.test', 'k-virt1'], ['Virt-2', 'virt2.example.test', 'k-virt2']] as [$name, $host, $apiKey]) {
    $servers[$name] = $ins('virtualizor_servers', [
        'source' => 'ui', 'name' => $name, 'host' => $host, 'created_by' => $users['admin'],
        'last_sync_at' => $at(86000), 'last_sync_status' => 'ok', 'last_success_at' => $at(86000), 'vps_count' => 16, 'last_sync_summary' => '{"vps":16}',
    ]);
    $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
    $sealed = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
        json_encode(['key' => $apiKey, 'pass' => 'fixture']), "roxipam:virtualizor:{$servers[$name]}:{$host}", $nonce, base64_decode(FIXTURE_DEPLOY_KEY)
    );
    $pdo->prepare('UPDATE virtualizor_servers SET credentials = ? WHERE id = ?')->execute(['v1:' . base64_encode($nonce . $sealed), $servers[$name]]);
}
for ($v = 1; $v <= 32; $v++) {
    $server = $v % 2 ? 'Virt-1' : 'Virt-2';
    $ins('virtualizor_vps', [
        'server_id' => $servers[$server], 'vpsid' => (string) (100 + $v), 'vps_name' => "v10{$v}", 'hostname' => "vps{$v}.example.test", 'state' => $v === 7 ? 'suspended' : 'running',
        'suspend_reason' => $v === 7 ? 'abuse' : null, 'virt' => 'kvm', 'os_name' => 'Debian 12', 'os_distro' => 'debian', 'plan_id' => '3', 'plan_name' => 'VPS-2G',
        'ram_mb' => 2048, 'cores' => 2, 'cpu_units' => 1000, 'disk_gb' => '40.00', 'bandwidth_limit_gb' => '2000.00', 'bandwidth_used_gb' => '12.50',
        'owner_uid' => (string) (10 + $v), 'owner_email' => "owner{$v}@example.test", 'mac' => sprintf('52:54:00:00:00:%02x', $v),
        'ipv4' => '["198.51.100.' . (9 + $v) . '"]', 'ipv6' => '[]', 'cpu_percent' => '3.50', 'ram_used_mb' => 900, 'disk_used_gb' => '11.00',
        'net_in' => 123456789, 'net_out' => 98765432, 'usage_at' => $at(86000), 'first_seen_at' => $at(9000), 'last_synced_at' => $at(86000),
    ]);
}
foreach ($ips as $n => [, $ipId]) {
    if ($n >= 19 && $n < 51) {
        $pdo->prepare('UPDATE ip_addresses SET virt_server_id = ? WHERE id = ?')->execute([$servers[($n - 18) % 2 ? 'Virt-1' : 'Virt-2'], $ipId]);
    }
}

for ($k = 0; $k < 120; $k++) {
    $ip = $ips[20 + $k % 20][2];
    [$type, $title, $sev] = $pick([
        ['ping_failed', "{$ip} unreachable", 'danger'], ['ping_recovered', "{$ip} back online", 'success'],
        ['scan_complete', 'Scan completed', 'info'], ['exposure', "Sensitive port open on {$ip}", 'warning'],
    ]);
    $ins('notifications', [
        'type' => $type, 'title' => $title, 'message' => 'fixture event', 'severity' => $sev, 'read' => (int) ($k < 80), 'target_url' => '/ip/detail?id=' . $ips[20 + $k % 20][1],
        'created_at' => $at(10000 + $k * 700),
    ]);
}
for ($a = 0; $a < 300; $a++) {
    $who = $pick(['alice', 'admin', 'bob@example.test', 'system']);
    $ins('audit_log', [
        'user_id' => $users[$who] ?? null, 'username' => $who, 'action' => $pick(['auth.login', 'ip.update', 'scan.create', 'exposure.ack', 'settings.update', 'branding.update']),
        'target' => $pick(['203.0.113.12', 'Global Settings', 'ipam.acme.example: Acme IPAM', '']), 'details' => $a % 4 ? '' : '{"via":"fixture"}', 'created_at' => $at(11000 + $a * 250),
    ]);
}

$pdo->commit();
echo "v1 sample rows written\n";
