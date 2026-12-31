<?php

declare(strict_types=1);

/*
 * SQL injection fuzz: drives every route of the real app (php -S with public/index.php, tenant guard
 * enforcing) with SQL meta-characters and malformed values, against a fresh database with two
 * tenants, the fake Proxmox API and the Virtualizor stub. tests/sql-injection-lint.php proves the
 * SQL text holds no input; this proves it at run time.
 *
 * Every route in src/routes.php needs a case below (a new route without one fails the run). For
 * each case, every input it reads (query string, JSON body, form fields; found in the controller
 * source and listed in the case) gets each payload in PAYLOADS in turn, as do the numeric ids in
 * its path; then the auth headers (X-Api-Key, X-Tenant, the agent's Bearer token, Host,
 * X-Forwarded-For, the session cookie) get them too. It asserts:
 *   - no response is a 5xx (an SQL syntax error, a TenantScopeError or a crash);
 *   - no response is slower than the route's baseline by more than SLOW_MS (SLEEP() never ran),
 *     re-tried twice before it counts;
 *   - a GET returns no more rows (counted as "id": keys) than without the parameter, and no
 *     response carries a tenant-B marker; tenant B's rows are unchanged at the end;
 *   - sort / order / dir / column / filter parameters with unknown columns change nothing;
 *   - free-text fields store and return each payload exactly as sent (it was data, not SQL), and
 *     searches treat %, _, ! and \ literally;
 *   - the schema has the same tables at the end (no DROP ran) and the guard log has no new error.
 *
 *   scripts/check-sql-injection.sh            (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/sql-injection-fuzz.php          (DB_* must point at a missing or empty database)
 *   php tests/sql-injection-fuzz.php --quick  (three payloads instead of all of them)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Support\Audit;
use App\Support\Tenant;
use App\Support\TenantGuard;
use App\Support\Uuid;

const MARK_A = 'FUZZA-5e1b';
const MARK_B = 'FUZZB-9c4d';
const PASSWORD = 'fuzz-pass-1234';
const CIDR = '192.0.2.0/24';
const SLOW_MS = 300;

/** Name => value. A value that is an array is sent where a string is expected. */
const PAYLOADS = [
    'quote' => "'",
    'two quotes' => "''",
    'backslash' => '\\',
    'dash comment' => "x' -- ",
    'hash comment' => "x' #",
    'block comment' => "x' /* */ '",
    'sleep' => "'; SELECT SLEEP(1); -- ",
    'sleep inline' => "x' OR SLEEP(1) OR '",
    'or double' => '" OR "1"="1',
    'or numeric' => '1 OR 1=1',
    'wildcards' => '%_',
    '8 KB' => 'FUZZ-LONG-',
    'nul byte' => "nul\0byte",
    'invalid utf-8' => "bad\xC3\x28utf\xFF8",
    'json object' => ['x' => "' OR 1=1 -- "],
];
const QUICK = ['quote', 'sleep', 'json object'];

if (env('TENANT_GUARD', 'enforce') === 'log') {
    fwrite(STDERR, "TENANT_GUARD=log is set: the fuzz must run with the guard enforcing\n");
    exit(1);
}

$quick = in_array('--quick', $argv, true);
$payloads = [];
foreach (PAYLOADS as $name => $value) {
    if ($quick && !in_array($name, QUICK, true)) {
        continue;
    }
    $payloads[$name] = $name === '8 KB' ? str_pad($value, 8192, 'x') : $value;
}

$appKey = base64_encode(random_bytes(32));
$_ENV['APP_KEY'] = $_SERVER['APP_KEY'] = $appKey;
putenv('APP_KEY=' . $appKey);

$failures = [];
$checks = 0;
$fail = static function (string $msg) use (&$failures): void {
    $failures[] = $msg;
    fwrite(STDOUT, '  FAIL ' . substr($msg, 0, 600) . "\n");
};
$ok = static function (bool $cond, string $msg) use (&$checks, $fail): bool {
    $checks++;
    if (!$cond) {
        $fail($msg);
    }
    return $cond;
};
$step = static fn (string $s) => fwrite(STDOUT, "== {$s}\n");
$show = static fn (mixed $v): string => is_array($v) ? json_encode($v) : (strlen((string) $v) > 40 ? substr(bin2hex((string) $v), 0, 24) . '...(' . strlen((string) $v) . ' bytes)' : json_encode($v, JSON_INVALID_UTF8_SUBSTITUTE));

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
$sh = static function (string $command, ?string $stdin = null) use ($root): array {
    $proc = proc_open(escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};
$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;
$tmp = sys_get_temp_dir() . '/roxipam-sqli-' . getmypid();
@mkdir($tmp);

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (tenant A, super-admin), tenants B, C and D');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php fuzz-admin', PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
foreach ([['tenant-b', 'Tenant B ' . MARK_B], ['tenant-c', 'Tenant C'], ['tenant-d', 'Tenant D']] as [$slug, $name]) {
    [$code, $out] = $sh('bin/tenant.php create ' . escapeshellarg($slug) . ' ' . escapeshellarg($name));
    $ok($code === 0, "tenant.php create {$slug}: " . trim($out)) || exit(1);
}
$tids = $q('SELECT id FROM tenants ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
[$tidA, $tidB, $tidC, $tidD] = array_map('intval', $tids);
$tables = static fn (): array => $q('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME', [$dbName])->fetchAll(PDO::FETCH_COLUMN);
$tablesBefore = $tables();

// ---------------------------------------------------------------------------------------------
$step('Seed both tenants');
$ins = static function (string $table, array $row) use ($q, $pdo): int {
    $cols = array_keys($row);
    $q('INSERT INTO `' . $table . '` (`' . implode('`, `', $cols) . '`) VALUES (' . implode(', ', array_fill(0, count($cols), '?')) . ')', array_values($row));
    return (int) $pdo->lastInsertId();
};
$seed = static function (int $tid, string $mark) use ($ins, $q): array {
    $low = strtolower($mark);
    $hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
    $t = ['tenant' => $tid, 'mark' => $mark];
    $t['group'] = $ins('ip_groups', ['tenant_id' => $tid, 'name' => "grp-{$low}", 'description' => "group {$mark}"]);
    $t['group2'] = $ins('ip_groups', ['tenant_id' => $tid, 'name' => "grp2-{$low}", 'description' => "group2 {$mark}"]);
    $first = (int) $q("SELECT id FROM users WHERE tenant_id = ? AND role = 'admin' ORDER BY id LIMIT 1", [$tid])->fetchColumn();
    foreach (['admin', 'viewer', 'client', 'spare', 'pw'] as $role) {
        if ($role === 'admin' && $first > 0) {
            $t['users'][$role] = $first;
            continue;
        }
        $t['users'][$role] = $ins('users', [
            'uuid' => Uuid::v4(), 'tenant_id' => $tid, 'username' => "{$low}-{$role}", 'password_hash' => $hash,
            'role' => in_array($role, ['spare', 'pw'], true) ? 'viewer' : $role, 'email' => "{$role}@{$low}.example.com",
            'group_id' => $role === 'client' ? $t['group'] : null,
        ]);
    }
    foreach ($t['users'] as $role => $id) {
        $t['usernames'][$role] = (string) $q('SELECT username FROM users WHERE id = ?', [$id])->fetchColumn();
    }
    $raw = 'roxy_' . bin2hex(random_bytes(24));
    $t['key'] = $raw;
    $t['key_id'] = $ins('api_keys', ['tenant_id' => $tid, 'name' => "key {$mark}", 'key_hash' => hash('sha256', $raw), 'prefix' => substr($raw, 0, 12) . '...', 'user_id' => $t['users']['admin']]);
    $t['key_spare'] = $ins('api_keys', ['tenant_id' => $tid, 'name' => "spare {$mark}", 'key_hash' => hash('sha256', $raw . 'x'), 'prefix' => 'roxy_spare..', 'user_id' => $t['users']['admin']]);
    $t['mfa_secret'] = App\Support\Totp::generateSecret();
    $t['mfa_user'] = $ins('users', ['uuid' => Uuid::v4(), 'tenant_id' => $tid, 'username' => "{$low}-mfa", 'password_hash' => $hash, 'role' => 'viewer']);
    $t['usernames']['mfa'] = "{$low}-mfa";
    $ins('user_totp', ['tenant_id' => $tid, 'user_id' => $t['mfa_user'], 'secret_enc' => App\Support\AppKey::seal($t['mfa_secret'], 'totp:' . $t['mfa_user']), 'enabled_at' => gmdate('Y-m-d H:i:s')]);
    $ins('user_recovery_codes', ['tenant_id' => $tid, 'user_id' => $t['mfa_user'], 'code_hash' => hash('sha256', "{$low}recovery1")]);
    $t['passkey'] = $ins('webauthn_credentials', [
        'tenant_id' => $tid, 'user_id' => $t['users']['admin'], 'credential_id' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
        'user_handle' => 'handle' . $low, 'rp_id' => '127.0.0.1', 'name' => "passkey {$mark}", 'public_key' => "-----BEGIN PUBLIC KEY-----\n{$mark}\n-----END PUBLIC KEY-----",
    ]);
    $t['user_session'] = $ins('user_sessions', ['tenant_id' => $tid, 'user_id' => $t['users']['viewer'], 'key_hash' => hash('sha256', random_bytes(16)), 'method' => 'password', 'ip' => '192.0.2.50', 'user_agent' => "agent {$mark}"]);
    $t['sso_slug'] = "sso-{$low}";
    $t['sso'] = $ins('oidc_providers', ['tenant_id' => $tid, 'slug' => $t['sso_slug'], 'type' => 'oidc', 'label' => "SSO {$mark}", 'issuer' => "https://id-{$low}.invalid", 'client_id' => "client-{$low}", 'scopes' => 'openid email', 'enabled' => 1]);
    $t['sso_link'] = $ins('user_identities', ['tenant_id' => $tid, 'provider_id' => $t['sso'], 'user_id' => $t['users']['viewer'], 'subject' => "subject-{$mark}", 'subject_hash' => hash('sha256', "subject-{$mark}"), 'email' => "{$low}@example.com", 'name' => "Person {$mark}"]);
    $t['subnet'] = $ins('subnets', ['tenant_id' => $tid, 'name' => "LAN {$mark}", 'cidr' => CIDR, 'description' => "subnet {$mark}"]);
    $t['subnet_spare'] = $ins('subnets', ['tenant_id' => $tid, 'name' => "Spare {$mark}", 'cidr' => '198.51.100.0/28', 'description' => "spare {$mark}"]);
    $t['ip_request'] = $ins('ip_requests', ['tenant_id' => $tid, 'user_id' => $t['users']['client'], 'subnet_id' => $t['subnet'], 'hostname' => "wanted-{$low}", 'note' => "request {$mark}"]);
    $hosts = [1 => "host1-{$low}", 2 => "lit-pct%x-{$low}", 3 => "lit-under_x-{$low}", 4 => "lit-bang!x-{$low}", 5 => "lit-bslash\\x-{$low}", 6 => "litxplainx-{$low}", 7 => "spare-{$low}"];
    foreach ($hosts as $n => $host) {
        $t['ips'][$n] = $ins('ip_addresses', [
            'tenant_id' => $tid, 'subnet_id' => $t['subnet'], 'ip' => "192.0.2.{$n}", 'hostname' => $host,
            'status' => $n <= 3 ? 'in_use' : 'free', 'os' => 'linux', 'notes' => "note {$mark}", 'open_ports' => '[]',
            'last_seen' => gmdate('Y-m-d H:i:s', time() - 3600),
        ]);
        $ins('ip_history', ['tenant_id' => $tid, 'ip_id' => $t['ips'][$n], 'old_status' => 'free', 'new_status' => 'in_use', 'changed_by' => 'scanner', 'details' => "seen {$mark}"]);
    }
    $t['tag'] = $ins('tags', ['tenant_id' => $tid, 'name' => "tag-{$low}", 'color' => '#123456']);
    $t['tag_spare'] = $ins('tags', ['tenant_id' => $tid, 'name' => "tag-spare-{$low}", 'color' => '#654321']);
    $ins('ip_tags', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'tag_id' => $t['tag']]);
    $ins('ip_group_members', ['tenant_id' => $tid, 'group_id' => $t['group'], 'ip_id' => $t['ips'][1]]);
    $ins('ping_targets', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'enabled' => 1]);
    $ins('ping_history', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'latency' => 7, 'reachable' => 1]);
    $t['port'] = $ins('custom_ports', ['tenant_id' => $tid, 'port' => '9999', 'service' => "svc-{$low}", 'product' => "product {$mark}"]);
    $t['node_token'] = 'tok_' . bin2hex(random_bytes(20));
    $t['node'] = $ins('scanner_nodes', [
        'tenant_id' => $tid, 'name' => "edge-{$low}", 'is_local' => 0, 'token_hash' => hash('sha256', $t['node_token']), 'enabled' => 1,
        'kind' => 'external', 'version' => '1.3.1', 'last_heartbeat_at' => gmdate('Y-m-d H:i:s'), 'public_addresses' => '["203.0.113.10"]',
    ]);
    $t['node_spare'] = $ins('scanner_nodes', ['tenant_id' => $tid, 'name' => "spare-{$low}", 'is_local' => 0, 'token_hash' => hash('sha256', random_bytes(16)), 'enabled' => 1, 'kind' => 'internal']);
    $t['deploy'] = $ins('scanner_deploys', [
        'tenant_id' => $tid, 'node_id' => $t['node'], 'method' => 'ssh_key', 'host' => 'deploy.example.com', 'username' => 'root',
        'server_url' => 'http://deploy.example.com', 'status' => 'failed', 'step' => 'done', 'log' => "deploy log {$mark}", 'error' => "err {$mark}",
    ]);
    $t['job'] = $ins('scan_jobs', [
        'tenant_id' => $tid, 'target' => CIDR, 'scan_type' => 'quick', 'status' => 'completed', 'progress' => 100, 'progress_text' => "done {$mark}",
        'started_at' => gmdate('Y-m-d H:i:s', time() - 7200), 'completed_at' => gmdate('Y-m-d H:i:s', time() - 7100), 'created_by' => $t['users']['admin'],
        'result_summary' => json_encode(['hosts' => [['ip' => '192.0.2.1', 'hostname' => "host1-{$low}"]]]),
    ]);
    $t['job2'] = $ins('scan_jobs', [
        'tenant_id' => $tid, 'target' => CIDR, 'scan_type' => 'quick', 'status' => 'completed', 'progress' => 100,
        'started_at' => gmdate('Y-m-d H:i:s', time() - 3600), 'completed_at' => gmdate('Y-m-d H:i:s', time() - 3500),
        'result_summary' => json_encode(['hosts' => [['ip' => '192.0.2.2', 'hostname' => "host2-{$low}"]]]),
    ]);
    $t['rule'] = $ins('exposure_rules', ['tenant_id' => $tid, 'scope' => 'subnet', 'subnet_id' => $t['subnet'], 'port_from' => 4444, 'port_to' => 4444, 'label' => "rule {$mark}"]);
    $t['rule_spare'] = $ins('exposure_rules', ['tenant_id' => $tid, 'scope' => 'subnet', 'subnet_id' => $t['subnet'], 'port_from' => 4445, 'port_to' => 4445, 'label' => "spare {$mark}"]);
    $now = gmdate('Y-m-d H:i:s');
    $t['finding'] = $ins('exposure_findings', [
        'tenant_id' => $tid, 'ip' => '192.0.2.1', 'port' => 3306, 'kind' => 'exposed_sensitive', 'subnet_id' => $t['subnet'], 'severity' => 'alert',
        'label' => "MySQL {$mark}", 'service' => 'mysql', 'banner' => "banner {$mark}", 'evidence' => json_encode(['mark' => $mark]),
        'first_seen' => $now, 'last_seen' => $now, 'opened_at' => $now, 'last_job_id' => $t['job'],
    ]);
    $t['virt'] = $ins('virtualizor_servers', ['tenant_id' => $tid, 'source' => 'ui', 'name' => "virt-{$low}", 'host' => 'virt.invalid', 'last_sync_status' => 'ok']);
    $t['vps'] = $ins('virtualizor_vps', ['tenant_id' => $tid, 'server_id' => $t['virt'], 'vpsid' => '101', 'vps_name' => 'v101', 'hostname' => "vps-{$low}", 'state' => 'running', 'ipv4' => '["192.0.2.4"]']);
    $t['pve'] = $ins('virtualizor_servers', ['tenant_id' => $tid, 'source' => 'ui', 'provider' => 'proxmox', 'name' => "pve-{$low}", 'host' => 'pve.invalid', 'token_name' => 'roxipam@pve!sync', 'verify_tls' => 0, 'last_sync_status' => 'ok']);
    $t['guest'] = $ins('virtualizor_vps', ['tenant_id' => $tid, 'server_id' => $t['pve'], 'vpsid' => '300', 'vps_name' => "guest-{$low}", 'hostname' => "guest-{$low}", 'state' => 'running', 'virt' => 'qemu', 'node' => 'pve1', 'ip_source' => 'agent', 'ipv4' => '["192.0.2.6"]']);
    $q("UPDATE ip_addresses SET vmid = '300', vname = ?, vserver = ?, virt_server_id = ?, virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ?", ["guest-{$low}", "pve-{$low}", $t['pve'], $t['ips'][6]]);
    $t['domain_name'] = "{$low}.example.com";
    $t['domain'] = $ins('domains', ['tenant_id' => $tid, 'domain' => $t['domain_name'], 'is_primary' => 0]);
    $ins('roles', ['tenant_id' => $tid, 'name' => 'auditor', 'label' => "Auditor {$mark}"]);
    Tenant::run($tid, static function () use ($mark, $t): void {
        Audit::log($t['users']['admin'], $t['usernames']['admin'], 'ip.update', "audit {$mark}", ['mark' => $mark]);
        Audit::log($t['users']['admin'], $t['usernames']['admin'], 'ip.update', 'lit-pct%x lit-under_x lit-bang!x lit-bslash\\x');
        Audit::notify('ping_failed', "192.0.2.1 unreachable {$mark}", "host1 {$mark}", 'danger', "/ip/detail?id={$t['ips'][1]}", 'ping:192.0.2.1', '192.0.2.1', 'down');
        Audit::notify('scan_complete', "Scan done {$mark} lit-pct%x", "scan {$mark}", 'info', '/scan');
    });
    $t['notification'] = (int) $q('SELECT id FROM notifications WHERE tenant_id = ? ORDER BY id LIMIT 1', [$tid])->fetchColumn();
    $t['occurrence'] = (int) $q('SELECT occurrence_id FROM notification_groups WHERE tenant_id = ? ORDER BY occurrence_id LIMIT 1', [$tid])->fetchColumn();
    $t['occurrence2'] = (int) $q('SELECT occurrence_id FROM notification_groups WHERE tenant_id = ? ORDER BY occurrence_id DESC LIMIT 1', [$tid])->fetchColumn();
    $q('UPDATE scan_jobs SET multi_node = 1 WHERE id = ?', [$t['job']]);
    $ins('scan_assignments', ['tenant_id' => $tid, 'job_id' => $t['job'], 'node_id' => $t['node'], 'status' => 'done', 'progress' => 100, 'ips_done' => 4, 'ips_total' => 4]);
    return $t;
};
$A = $seed($tidA, MARK_A);
$A['agent_job'] = $ins('scan_jobs', ['tenant_id' => $tidA, 'target' => '192.0.2.0/30', 'scan_type' => 'quick', 'status' => 'running', 'multi_node' => 1, 'started_at' => gmdate('Y-m-d H:i:s')]);
$A['assignment'] = $ins('scan_assignments', ['tenant_id' => $tidA, 'job_id' => $A['agent_job'], 'node_id' => $A['node'], 'status' => 'running', 'ips_total' => 4]);
/** Puts the agent's assignment back to running, so every fuzzed progress/results request reaches it. */
$assignmentReset = static function () use ($q, $A): void {
    $q("UPDATE scan_assignments SET status = 'running', error = NULL, completed_at = NULL WHERE id = ?", [$A['assignment']]);
    $q("UPDATE scan_jobs SET status = 'running', completed_at = NULL WHERE id = ?", [$A['agent_job']]);
};
$B = $seed($tidB, MARK_B);
$subnetC = $ins('subnets', ['tenant_id' => $tidC, 'name' => 'C pool', 'cidr' => '198.51.100.128/28']);
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");

/** Checksum of every tenant-B row (tenant tables, its domains and its tenants row). */
$columns = [];
foreach ($q('SELECT TABLE_NAME AS t, COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME, ORDINAL_POSITION', [$dbName])->fetchAll() as $r) {
    $columns[$r['t']][] = $r['c'];
}
$checksum = static function (int $tid) use ($q, $columns): array {
    $out = [];
    foreach ([...TenantGuard::TABLES, 'domains'] as $table) {
        $expr = 'CONCAT_WS(\'|\', ' . implode(', ', array_map(static fn ($c) => "COALESCE(`{$c}`, '\\\\N')", $columns[$table])) . ')';
        $row = $q("SELECT COUNT(*) AS n, COALESCE(SUM(CRC32({$expr})), 0) AS s FROM `{$table}` WHERE tenant_id = ?", [$tid])->fetch();
        $out[$table] = "{$row['n']}:{$row['s']}";
    }
    $out['tenants'] = (string) $q('SELECT CONCAT_WS(\'|\', id, slug, name, is_default, status, scan_any_target) FROM tenants WHERE id = ?', [$tid])->fetchColumn();
    return $out;
};
$bBefore = $checksum($tidB);

// ---------------------------------------------------------------------------------------------
$step('Start the fake Proxmox API, the Virtualizor stub and the app');
$freePort = static function (): int {
    $probe = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
    fclose($probe);
    return $port;
};
$pvePort = $freePort();
$procs = [];
$procs[] = proc_open(
    [PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$pvePort}", "--state={$tmp}/pve.json", '--init'],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/pve.log", 'a'], 2 => ['file', "{$tmp}/pve.log", 'a']],
    $pipes,
    $root
);
file_put_contents("{$tmp}/vps.json", json_encode(['key-a' => [['vpsid' => 501, 'hostname' => 'vm-a.example.com', 'ips' => ['192.0.2.5']]]]));
$procs[] = proc_open(
    'exec env STUB_VPS_FILE=' . escapeshellarg("{$tmp}/vps.json") . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/virt.log", 'a'], 2 => ['file', "{$tmp}/virt.log", 'a']],
    $pipes,
    $root
);
$port = $freePort();
$base = "http://127.0.0.1:{$port}";
$serverEnv = [
    'PHP_CLI_SERVER_WORKERS' => '4', 'NMAP_PATH' => $root . '/tests/stubs/nmap', 'PING_PATH' => $root . '/tests/stubs/ping',
    'APP_URL' => $base, 'TENANT_GUARD' => 'enforce', 'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)), 'APP_KEY' => $appKey,
    'PROXMOX_TIMEOUT' => '2', 'TRUSTED_PROXIES' => '', 'HYPERVISOR_ALLOW_LOOPBACK' => 'true',
];
$envPrefix = '';
foreach ($serverEnv as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$procs[] = proc_open(
    'exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$tmp}/app.log", 'a'], 2 => ['file', "{$tmp}/app.log", 'a']],
    $pipes,
    $root
);
register_shutdown_function(static function () use (&$procs, $tmp): void {
    foreach ($procs as $p) {
        if (is_resource($p)) {
            proc_terminate($p);
        }
    }
    array_map('unlink', glob("{$tmp}/*") ?: []);
    @rmdir($tmp);
});
for ($i = 0; $i < 200 && (!@fsockopen('127.0.0.1', $port) || !@fsockopen('127.0.0.1', $pvePort) || !@fsockopen('127.0.0.1', 4085)); $i++) {
    usleep(100_000);
}
$ok((bool) @fsockopen('127.0.0.1', $port), 'the app listens') || exit(1);

/**
 * One HTTP request through curl. $who: null (anonymous) or ['session' => cookie] / ['key' => raw] /
 * ['agent' => token], plus 'headers' (extra lines) and 'from' (a 127.0.0.0/8 source address).
 * $body: null, an array sent as JSON, ['__form' => [...]] form-encoded, or ['__raw' => string] as is.
 *
 * @return array{status: int, body: string, ms: float, headers: string}
 */
$http = static function (string $method, string $path, ?array $body = null, ?array $who = null, int $timeout = 30) use ($base): array {
    $headers = ['Accept: application/json'];
    $content = null;
    if ($body !== null) {
        if (array_key_exists('__form', $body)) {
            $headers[] = 'Content-Type: application/x-www-form-urlencoded';
            $content = http_build_query($body['__form']);
        } elseif (array_key_exists('__raw', $body)) {
            $headers[] = 'Content-Type: application/json';
            $content = $body['__raw'];
        } else {
            $headers[] = 'Content-Type: application/json';
            $content = json_encode($body, JSON_THROW_ON_ERROR);
        }
    }
    if (isset($who['session'])) {
        $headers[] = 'Cookie: ' . $who['session'];
        $headers[] = 'X-Requested-With: XMLHttpRequest';
    }
    if (isset($who['key'])) {
        $headers[] = 'X-Api-Key: ' . $who['key'];
    }
    if (isset($who['agent'])) {
        $headers[] = 'Authorization: Bearer ' . $who['agent'];
    }
    foreach ($who['headers'] ?? [] as $line) {
        $headers[] = $line;
    }
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
        CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => $timeout, CURLOPT_FOLLOWLOCATION => false,
    ]);
    if ($content !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $content);
    }
    if (isset($who['from'])) {
        curl_setopt($ch, CURLOPT_INTERFACE, $who['from']);
    }
    $resp = (string) curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $ms = (float) curl_getinfo($ch, CURLINFO_TOTAL_TIME) * 1000;
    $hsize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    return ['status' => $status, 'body' => substr($resp, $hsize), 'ms' => $ms, 'headers' => substr($resp, 0, $hsize)];
};
$cookieOf = static function (array $r): ?string {
    return preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/mi', $r['headers'], $m) ? $m[1] : null;
};
$login = static function (string $username) use ($http, $cookieOf, $q): ?string {
    $q('DELETE FROM auth_throttle');
    $r = $http('POST', '/api/auth/login', ['username' => $username, 'password' => PASSWORD]);
    return $r['status'] === 200 ? $cookieOf($r) : null;
};
$admin = ['session' => (string) $login($A['usernames']['admin'])];
$ok($admin['session'] !== '', 'tenant-A admin (super-admin) logs in') || exit(1);
$apiKey = ['key' => $A['key']];
$agent = ['agent' => $A['node_token']];
// The agent API allows 120 requests a minute per node, counted in storage/cache/agent-rate: clear the
// count after each fuzzed agent request (so the fuzz reaches past the limit) and at the end (so the
// next suite run in this checkout starts from zero).
$agentRate = static function () use ($root, $A): void {
    @unlink("{$root}/storage/cache/agent-rate/{$A['node']}.json");
};
register_shutdown_function($agentRate);
$pwUser = static fn (): array => ['session' => (string) $login($A['usernames']['pw'])];
$q('UPDATE users SET is_super_admin = 1 WHERE id = ?', [$A['users']['admin']]);

// Real hypervisor servers for tenant A, pointing at the fakes.
$r = $http('POST', '/api/virtualizor/servers', ['name' => 'stub-' . strtolower(MARK_A), 'host' => '127.0.0.1', 'key' => 'key-a', 'pass' => 'x'], $admin);
$ok($r['status'] >= 200 && $r['status'] < 300, "A adds a Virtualizor server on the stub ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$virtLive = (int) (json_decode($r['body'], true)['id'] ?? $q('SELECT MAX(id) FROM virtualizor_servers WHERE tenant_id = ? AND provider = ?', [$tidA, 'virtualizor'])->fetchColumn());
$r = $http('POST', '/api/proxmox/servers', ['name' => 'pve-live', 'host' => "127.0.0.1:{$pvePort}", 'token_id' => 'roxipam@pve!sync', 'secret' => '11111111-2222-4333-8444-555555555555', 'verify_tls' => false], $admin);
$ok($r['status'] === 201, "A adds a Proxmox server on the fake API ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$pveLive = (int) (json_decode($r['body'], true)['id'] ?? 0);
$r = $http('POST', '/api/proxmox/sync', null, $admin, 60);
$ok($r['status'] === 200 || $r['status'] === 502, "a first Proxmox sync runs ({$r['status']})");
$guestLive = (int) $q('SELECT id FROM virtualizor_vps WHERE tenant_id = ? AND server_id = ? ORDER BY id LIMIT 1', [$tidA, $pveLive])->fetchColumn();
$q("UPDATE ip_addresses SET vmid = '501', vname = 'vm-a', vserver = 'stub', virt_server_id = ? WHERE id = ?", [$virtLive, $A['ips'][5]]);
$http('POST', '/api/virtualizor/sync', null, $admin, 60);
$vpsLive = (int) $q('SELECT id FROM virtualizor_vps WHERE tenant_id = ? AND server_id = ? ORDER BY id LIMIT 1', [$tidA, $virtLive])->fetchColumn();
$q('UPDATE virtualizor_servers SET power_enabled = 1, console_enabled = 1 WHERE id IN (?, ?)', [$virtLive, $pveLive]);

// ---------------------------------------------------------------------------------------------
/*
 * The case table: "METHOD /route" => [method, path, body or null, who, options]. who: 'admin'
 * (session of A's admin, a super-admin), 'key' (A's admin API key), 'agent' (node token), 'anon',
 * 'pw' (a fresh session of a user whose password may change), 'mfa' (a fresh session waiting for
 * its second factor), 'csrf:<page>' (an anonymous form with the token from <page>).
 * options: 'slots' => extra input names, 'last' => run after the others (it deletes or locks
 * something), 'reset' => callable run before the first request and after every request, 'noTiming' => upstream-bound routes
 * whose time depends on the fake APIs.
 */
$a = $A;
$requestReset = static function () use ($q, $A, $tidA): void {
    $q('DELETE FROM ip_requests WHERE tenant_id = ? AND id <> ?', [$tidA, $A['ip_request']]);
    $q("UPDATE ip_requests SET status = 'pending', ip = NULL WHERE id = ?", [$A['ip_request']]);
    $q('DELETE FROM ip_group_members WHERE ip_id = ?', [$A['ips'][7]]);
    $q("UPDATE ip_addresses SET status = 'free' WHERE id = ?", [$A['ips'][7]]);
    $q('UPDATE subnets SET client_requests = 1 WHERE id = ?', [$A['subnet']]);
    $q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'ip_requests_enabled', 'true') ON DUPLICATE KEY UPDATE value = VALUES(value)", [$tidA]);
};
$cases = [
    'POST /api/auth/login' => ['POST', '/api/auth/login', ['username' => $a['usernames']['viewer'], 'password' => PASSWORD], 'anon', ['reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/logout' => ['POST', '/api/auth/logout', null, 'pw', []],
    'PUT /api/auth/password' => ['PUT', '/api/auth/password', ['currentPassword' => PASSWORD, 'newPassword' => 'another-pass-123'], 'pw', ['reset' => static fn () => $q('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash(PASSWORD, PASSWORD_BCRYPT), $a['users']['pw']])]],
    'PUT /api/auth/reset-password/(\d+)' => ['PUT', "/api/auth/reset-password/{$a['users']['spare']}", ['newPassword' => 'changed-12345'], 'admin', []],
    'GET /api/auth/me' => ['GET', '/api/auth/me', null, 'admin', []],
    'POST /api/auth/2fa' => ['POST', '/api/auth/2fa', ['code' => '123456'], 'mfa', ['slots' => ['recovery_code'], 'expect' => [401]]],
    'GET /api/auth/2fa' => ['GET', '/api/auth/2fa', null, 'admin', []],
    'POST /api/auth/totp/setup' => ['POST', '/api/auth/totp/setup', ['password' => PASSWORD], 'pw', ['slots' => ['password'], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/totp/enable' => ['POST', '/api/auth/totp/enable', ['code' => '123456'], 'admin', ['expect' => [400], 'before' => static fn () => $http('POST', '/api/auth/totp/setup', ['password' => PASSWORD], $admin)]],
    'POST /api/auth/totp/disable' => ['POST', '/api/auth/totp/disable', ['password' => PASSWORD], 'pw', ['slots' => ['password', 'code'], 'expect' => [200, 409]]],
    'POST /api/auth/recovery-codes' => ['POST', '/api/auth/recovery-codes', ['password' => PASSWORD], 'pw', ['slots' => ['password', 'code'], 'expect' => [409]]],
    'POST /api/auth/2fa/resend' => ['POST', '/api/auth/2fa/resend', null, 'mfa', ['expect' => [409, 429]]],
    'PUT /api/auth/email' => ['PUT', '/api/auth/email', ['email' => 'pw@example.com', 'password' => PASSWORD], 'pw', ['slots' => ['email', 'password'], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/email/verify' => ['POST', '/api/auth/email/verify', null, 'pw', ['expect' => [409, 429], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/email-2fa/enable' => ['POST', '/api/auth/email-2fa/enable', ['password' => PASSWORD], 'pw', ['slots' => ['password'], 'expect' => [403, 409, 429], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/email-2fa/disable' => ['POST', '/api/auth/email-2fa/disable', ['password' => PASSWORD], 'pw', ['slots' => ['password'], 'expect' => [403, 409, 429], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/passkey/options' => ['POST', '/api/auth/passkey/options', ['username' => $a['usernames']['admin']], 'xhrlocal', ['slots' => ['username']]],
    'POST /api/auth/passkey/login' => ['POST', '/api/auth/passkey/login', ['id' => 'AAAA', 'clientDataJSON' => 'e30', 'authenticatorData' => 'AA', 'signature' => 'AA', 'userHandle' => 'AA'], 'xhrlocal', ['slots' => ['id', 'clientDataJSON', 'authenticatorData', 'signature', 'userHandle'], 'expect' => [401], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /api/auth/passkeys' => ['GET', '/api/auth/passkeys', null, 'admin', []],
    'POST /api/auth/passkeys/options' => ['POST', '/api/auth/passkeys/options', ['password' => PASSWORD], 'adminlocal', ['slots' => ['password'], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/auth/passkeys' => ['POST', '/api/auth/passkeys', ['name' => 'key', 'clientDataJSON' => 'e30', 'attestationObject' => 'AA'], 'adminlocal', ['slots' => ['clientDataJSON', 'attestationObject'], 'expect' => [400], 'before' => static fn () => $http('POST', '/api/auth/passkeys/options', ['password' => PASSWORD], $admin + ['headers' => ['Host: localhost']])]],
    'PUT /api/auth/passkeys/(\d+)' => ['PUT', "/api/auth/passkeys/{$a['passkey']}", ['name' => 'renamed'], 'admin', []],
    'DELETE /api/auth/passkeys/(\d+)' => ['DELETE', "/api/auth/passkeys/{$a['passkey']}", null, 'admin', ['last' => true]],
    'GET /api/auth/sessions' => ['GET', '/api/auth/sessions', null, 'admin', []],
    'DELETE /api/auth/sessions' => ['DELETE', '/api/auth/sessions', null, 'admin', ['last' => true]],
    'DELETE /api/auth/sessions/(\d+)' => ['DELETE', "/api/auth/sessions/{$a['user_session']}", null, 'admin', ['last' => true, 'expect' => [404]]],
    'GET /api/users/(\d+)/sessions' => ['GET', "/api/users/{$a['users']['viewer']}/sessions", null, 'admin', []],
    'DELETE /api/users/(\d+)/sessions/(\d+)' => ['DELETE', "/api/users/{$a['users']['viewer']}/sessions/{$a['user_session']}", null, 'admin', ['last' => true]],
    'DELETE /api/users/(\d+)/sessions' => ['DELETE', "/api/users/{$a['users']['viewer']}/sessions", null, 'admin', ['last' => true]],
    'POST /api/users/(\d+)/reset-2fa' => ['POST', "/api/users/{$a['mfa_user']}/reset-2fa", null, 'admin', ['last' => true]],
    'GET /api/auth/sso' => ['GET', '/api/auth/sso', null, 'admin', []],
    'POST /api/auth/sso/([a-z0-9-]+)/link' => ['POST', "/api/auth/sso/{$a['sso_slug']}/link", ['password' => PASSWORD], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['password'], 'noTiming' => true, 'expect' => [502]]],
    'POST /api/auth/sso/([a-z0-9-]+)/confirm' => ['POST', "/api/auth/sso/{$a['sso_slug']}/confirm", null, 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'noTiming' => true, 'expect' => [502]]],
    'DELETE /api/auth/sso/([a-z0-9-]+)' => ['DELETE', "/api/auth/sso/{$a['sso_slug']}", ['password' => PASSWORD], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['password'], 'expect' => [404]]],
    'GET /api/tenants' => ['GET', '/api/tenants', null, 'admin', []],
    'POST /api/tenants/switch' => ['POST', '/api/tenants/switch', ['tenant_id' => $tidA], 'freshadmin', ['slots' => ['slug']]],
    'POST /api/tenants' => ['POST', '/api/tenants', ['name' => 'Fuzz tenant', 'slug' => 'fuzz-tenant'], 'admin', []],
    'POST /api/tenants/move' => ['POST', '/api/tenants/move', ['from' => (string) $tidC, 'to' => (string) $tidD, 'subnets' => [$subnetC], 'dry_run' => true], 'admin', ['slots' => ['subnets', 'users', 'nodes', 'virtualizor', 'groups']]],
    'PUT /api/tenants/(\d+)' => ['PUT', "/api/tenants/{$tidC}", ['name' => 'Tenant C', 'scan_any_target' => false], 'admin', []],
    'POST /api/tenants/(\d+)/suspend' => ['POST', "/api/tenants/{$tidC}/suspend", null, 'admin', []],
    'POST /api/tenants/(\d+)/resume' => ['POST', "/api/tenants/{$tidC}/resume", null, 'admin', []],
    'GET /api/tenants/(\d+)/movable' => ['GET', "/api/tenants/{$tidC}/movable", null, 'admin', []],
    'GET /api/platform/audit' => ['GET', '/api/platform/audit', null, 'admin', []],
    'GET /api/platform/domains' => ['GET', '/api/platform/domains', null, 'admin', []],
    'GET /api/platform/users' => ['GET', '/api/platform/users', null, 'admin', []],
    'PUT /api/platform/users/(\d+)/super-admin' => ['PUT', "/api/platform/users/{$a['users']['spare']}/super-admin", ['is_super_admin' => false], 'admin', []],
    'GET /api/system/settings' => ['GET', '/api/system/settings', null, 'admin', []],
    'PUT /api/system/settings' => ['PUT', '/api/system/settings', ['max_concurrent_scans' => 2], 'admin', ['slots' => ['max_concurrent_scans', 'max_foreign_running', 'virtualizor_verify_tls']]],
    'GET /api/system/mail' => ['GET', '/api/system/mail', null, 'admin', []],
    'PUT /api/system/mail' => ['PUT', '/api/system/mail', ['host' => 'smtp.example.com', 'port' => 587, 'encryption' => 'starttls', 'from_address' => 'ipam@example.com', 'from_name' => 'ROXIPAM'], 'admin', ['slots' => ['host', 'port', 'encryption', 'verify_tls', 'username', 'password', 'clear_password', 'from_address', 'from_name']]],
    'POST /api/system/mail/test' => ['POST', '/api/system/mail/test', ['to' => 'rcpt@example.com'], 'admin', ['slots' => ['to'], 'expect' => [409], 'before' => static fn () => $q("DELETE FROM settings WHERE `key` = 'smtp_host'")]],
    'GET /mail/preview/([a-z0-9-]+)' => ['GET', '/mail/preview/two-factor-code', null, 'admin', ['slots' => ['domain', 'format']]],

    'GET /api/branding' => ['GET', '/api/branding', null, 'anon', []],
    'GET /api/branding/admin' => ['GET', '/api/branding/admin', null, 'admin', []],
    'POST /api/branding/save' => ['POST', '/api/branding/save', ['__form' => ['site_name' => 'ROXIPAM']], 'admin', ['slots' => ['domain', 'site_name', 'tagline', 'login_subtitle', 'footer_text', 'primary_color']]],
    'POST /api/branding/reset' => ['POST', '/api/branding/reset', [], 'admin', []],
    'POST /api/branding/reset-color' => ['POST', '/api/branding/reset-color', ['key' => 'primary_color'], 'admin', []],
    'GET /api/domains' => ['GET', '/api/domains', null, 'admin', []],
    'POST /api/domains' => ['POST', '/api/domains', ['domain' => 'fuzz.example.com', 'provision' => false], 'admin', []],
    'PUT /api/domains/(\d+)' => ['PUT', "/api/domains/{$a['domain']}", ['tenant_id' => $tidA], 'admin', ['slots' => ['tenant_id']]],
    'DELETE /api/domains/(\d+)' => ['DELETE', "/api/domains/{$a['domain']}", null, 'admin', ['last' => true]],
    'POST /api/domains/(\d+)/primary' => ['POST', "/api/domains/{$a['domain']}/primary", null, 'admin', []],
    'POST /api/domains/(\d+)/provision' => ['POST', "/api/domains/{$a['domain']}/provision", null, 'admin', ['expect' => [400]]],
    'POST /api/domains/(\d+)/renew-cert' => ['POST', "/api/domains/{$a['domain']}/renew-cert", null, 'admin', ['expect' => [400]]],
    'GET /api/nginx-config' => ['GET', '/api/nginx-config', null, 'admin', []],

    'GET /api/subnets/(\d+)/ips' => ['GET', "/api/subnets/{$a['subnet']}/ips", null, 'admin', []],
    'POST /api/ips/import' => ['POST', '/api/ips/import', ['subnet_id' => $a['subnet'], 'ips' => ['192.0.2.50']], 'admin', []],
    'PUT /api/ips/bulk' => ['PUT', '/api/ips/bulk', ['ids' => [$a['ips'][7]], 'status' => 'reserved', 'notes' => 'bulk'], 'admin', []],
    'GET /api/ips/all' => ['GET', '/api/ips/all', null, 'key', []],
    'GET /api/ips/(\d+)' => ['GET', "/api/ips/{$a['ips'][1]}", null, 'admin', []],
    'PUT /api/ips/(\d+)' => ['PUT', "/api/ips/{$a['ips'][7]}", ['hostname' => 'spare', 'status' => 'free'], 'admin', []],
    'POST /api/ips' => ['POST', '/api/ips', ['subnet_id' => $a['subnet'], 'ip' => '192.0.2.77'], 'admin', []],
    'DELETE /api/ips/(\d+)' => ['DELETE', "/api/ips/{$a['ips'][7]}", null, 'admin', ['last' => true]],

    'GET /api/subnets' => ['GET', '/api/subnets', null, 'admin', []],
    'POST /api/subnets' => ['POST', '/api/subnets', ['name' => 'new', 'cidr' => '198.51.100.64/28'], 'admin', []],
    'GET /api/subnets/(\d+)' => ['GET', "/api/subnets/{$a['subnet']}", null, 'admin', []],
    'PUT /api/subnets/(\d+)' => ['PUT', "/api/subnets/{$a['subnet_spare']}", ['name' => 'spare'], 'admin', []],
    'DELETE /api/subnets/(\d+)' => ['DELETE', "/api/subnets/{$a['subnet_spare']}", null, 'admin', ['last' => true]],

    'POST /api/scans' => ['POST', '/api/scans', ['target' => '192.0.2.0/30', 'scan_type' => 'quick'], 'admin', []],
    'GET /api/scans' => ['GET', '/api/scans', null, 'admin', []],
    'GET /api/scans/(\d+)/stream' => ['GET', "/api/scans/{$a['job']}/stream", null, 'admin', ['noTiming' => true]],
    'GET /api/scans/(\d+)' => ['GET', "/api/scans/{$a['job']}", null, 'admin', []],
    'GET /api/scans/(\d+)/comparison' => ['GET', "/api/scans/{$a['job']}/comparison", null, 'admin', []],

    'GET /api/exposure/findings' => ['GET', '/api/exposure/findings', null, 'admin', []],
    'GET /api/exposure/findings/(\d+)' => ['GET', "/api/exposure/findings/{$a['finding']}", null, 'admin', []],
    'POST /api/exposure/findings/bulk' => ['POST', '/api/exposure/findings/bulk', ['action' => 'acknowledge', 'ids' => [$a['finding']], 'note' => 'n'], 'admin', ['slots' => ['note', 'reason']]],
    'POST /api/exposure/findings/(\d+)/acknowledge' => ['POST', "/api/exposure/findings/{$a['finding']}/acknowledge", ['note' => 'x'], 'admin', []],
    'POST /api/exposure/findings/(\d+)/accept' => ['POST', "/api/exposure/findings/{$a['finding']}/accept", ['reason' => 'x'], 'admin', ['before' => static fn () => $q("UPDATE exposure_findings SET state = 'open', accepted_at = NULL WHERE id = ?", [$a['finding']])]],
    'POST /api/exposure/findings/(\d+)/reopen' => ['POST', "/api/exposure/findings/{$a['finding']}/reopen", null, 'admin', ['before' => static fn () => $q("UPDATE exposure_findings SET state = 'accepted', accepted_at = UTC_TIMESTAMP() WHERE id = ?", [$a['finding']])]],
    'GET /api/exposure/policy' => ['GET', '/api/exposure/policy', null, 'admin', []],
    'POST /api/exposure/policy' => ['POST', '/api/exposure/policy', ['scope' => 'subnet', 'subnet_id' => $a['subnet'], 'ports' => '5555', 'action' => 'sensitive', 'severity' => 'alert', 'label' => 'x'], 'admin', []],
    'PUT /api/exposure/policy/(\d+)' => ['PUT', "/api/exposure/policy/{$a['rule']}", ['scope' => 'global', 'ports' => '4444', 'action' => 'sensitive', 'severity' => 'alert', 'label' => 'r'], 'admin', []],
    'DELETE /api/exposure/policy/(\d+)' => ['DELETE', "/api/exposure/policy/{$a['rule_spare']}", null, 'admin', ['last' => true]],
    'GET /api/exposure/coverage' => ['GET', '/api/exposure/coverage', null, 'admin', []],
    'GET /api/subnets/(\d+)/scanning' => ['GET', "/api/subnets/{$a['subnet']}/scanning", null, 'admin', []],
    'PUT /api/subnets/(\d+)/auto-scan' => ['PUT', "/api/subnets/{$a['subnet']}/auto-scan", ['nodes' => [$a['node']], 'include_external' => false], 'admin', []],
    'PUT /api/subnets/(\d+)/schedule' => ['PUT', "/api/subnets/{$a['subnet']}/schedule", ['mode' => 'custom', 'interval' => '24h', 'time' => '03:00', 'type' => 'quick'], 'admin', []],
    'GET /api/ip-requests' => ['GET', '/api/ip-requests', null, 'admin', ['slots' => ['status', 'page', 'limit']]],
    'POST /api/ip-requests' => ['POST', '/api/ip-requests', ['subnet_id' => $a['subnet'], 'hostname' => 'fuzz.example.com', 'note' => 'fuzz'], 'client', ['reset' => $requestReset]],
    'POST /api/ip-requests/(\d+)/cancel' => ['POST', "/api/ip-requests/{$a['ip_request']}/cancel", null, 'client', ['reset' => $requestReset]],
    'POST /api/ip-requests/(\d+)/approve' => ['POST', "/api/ip-requests/{$a['ip_request']}/approve", ['ip' => '192.0.2.7', 'reserved_until' => null], 'admin', ['slots' => ['ip', 'reserved_until'], 'reset' => $requestReset]],
    'POST /api/ip-requests/(\d+)/reject' => ['POST', "/api/ip-requests/{$a['ip_request']}/reject", ['reason' => 'no'], 'admin', ['reset' => $requestReset]],
    'PUT /api/subnets/(\d+)/perspective' => ['PUT', "/api/subnets/{$a['subnet']}/perspective", ['node_id' => $a['node'], 'perspective' => 'internal'], 'admin', []],
    'GET /api/exposure/ip-perspective' => ['GET', '/api/exposure/ip-perspective?ip=192.0.2.1', null, 'admin', []],
    'PUT /api/exposure/ip-perspective' => ['PUT', '/api/exposure/ip-perspective', ['ip' => '192.0.2.1', 'node_id' => $a['node'], 'perspective' => 'internal'], 'admin', []],

    'GET /api/inventory/services' => ['GET', '/api/inventory/services', null, 'admin', []],
    'GET /api/inventory/services/export' => ['GET', '/api/inventory/services/export?format=json', null, 'admin', []],
    'GET /api/inventory/software' => ['GET', '/api/inventory/software', null, 'admin', []],
    'GET /api/inventory/certificates' => ['GET', '/api/inventory/certificates', null, 'admin', []],
    'GET /api/inventory/certificates/export' => ['GET', '/api/inventory/certificates/export?format=json', null, 'admin', []],
    'GET /api/inventory/filters' => ['GET', '/api/inventory/filters', null, 'admin', []],

    'GET /api/scanners' => ['GET', '/api/scanners', null, 'admin', []],
    'POST /api/scanners' => ['POST', '/api/scanners', ['name' => 'edge-new', 'kind' => 'internal'], 'admin', ['slots' => ['transport', 'server_url']]],
    'PUT /api/scanners/(\d+)' => ['PUT', "/api/scanners/{$a['node_spare']}", ['name' => 'spare'], 'admin', ['slots' => ['transport', 'server_url']]],
    'POST /api/scanners/(\d+)/rotate' => ['POST', "/api/scanners/{$a['node_spare']}/rotate", null, 'admin', []],
    'POST /api/scanners/(\d+)/revoke' => ['POST', "/api/scanners/{$a['node_spare']}/revoke", null, 'admin', ['last' => true]],
    'DELETE /api/scanners/(\d+)' => ['DELETE', "/api/scanners/{$a['node_spare']}", null, 'admin', ['last' => true]],
    'PUT /api/scanners/(\d+)/sharing' => ['PUT', "/api/scanners/{$a['node_spare']}/sharing", ['shared' => false], 'admin', []],
    'GET /api/scanners/tailnet' => ['GET', '/api/scanners/tailnet', null, 'admin', ['noTiming' => true]],
    'POST /api/scanners/(\d+)/deploy' => ['POST', "/api/scanners/{$a['node_spare']}/deploy", ['method' => 'key', 'host' => '127.0.0.1', 'port' => 1, 'username' => 'root', 'private_key' => 'x'], 'admin', ['slots' => ['private_key', 'password', 'passphrase', 'server_url'], 'noTiming' => true]],
    'GET /api/scanners/(\d+)/deploys' => ['GET', "/api/scanners/{$a['node']}/deploys", null, 'admin', []],
    'POST /api/scanners/(\d+)/retrust' => ['POST', "/api/scanners/{$a['node']}/retrust", null, 'admin', []],
    'DELETE /api/scanners/(\d+)/credentials' => ['DELETE', "/api/scanners/{$a['node']}/credentials", null, 'admin', []],
    'GET /api/scanner-deploys/(\d+)' => ['GET', "/api/scanner-deploys/{$a['deploy']}", null, 'admin', []],
    'GET /api/scanner-deploys/(\d+)/stream' => ['GET', "/api/scanner-deploys/{$a['deploy']}/stream", null, 'admin', ['noTiming' => true]],

    'POST /api/agent/heartbeat' => ['POST', '/api/agent/heartbeat', ['version' => '1.3.1', 'capabilities' => ['privileged' => false], 'agent' => ['url' => 'http://edge.example.com']], 'agent', ['slots' => ['version', 'capabilities', 'network', 'agent']]],
    'POST /api/agent/claim' => ['POST', '/api/agent/claim', ['version' => '1.3.1'], 'agent', ['slots' => ['version', 'capabilities']]],
    'POST /api/agent/progress' => ['POST', '/api/agent/progress', ['assignment_id' => $A['assignment'], 'ips_done' => 1, 'text' => 'x'], 'agent', ['slots' => ['assignment_id'], 'reset' => $assignmentReset]],
    'POST /api/agent/results' => ['POST', '/api/agent/results', ['assignment_id' => $A['assignment'], 'observations' => [['ip' => '192.0.2.1', 'status' => 'up', 'hostname' => 'h', 'ports' => []]], 'ips_done' => 1, 'done' => false], 'agent', ['slots' => ['assignment_id'], 'reset' => $assignmentReset]],
    'GET /api/agent/bundle' => ['GET', '/api/agent/bundle', null, 'agent', ['noTiming' => true]],

    'GET /api/dashboard/client' => ['GET', '/api/dashboard/client', null, 'client', []],
    'GET /api/dashboard/activity' => ['GET', '/api/dashboard/activity', null, 'admin', []],
    'GET /api/dashboard/trends' => ['GET', '/api/dashboard/trends', null, 'admin', []],
    'GET /api/dashboard/health' => ['GET', '/api/dashboard/health', null, 'admin', []],
    'GET /api/dashboard' => ['GET', '/api/dashboard', null, 'admin', []],
    'GET /api/health' => ['GET', '/api/health', null, 'admin', []],

    'GET /api/settings/sign-in-policy' => ['GET', '/api/settings/sign-in-policy', null, 'admin', []],
    'PUT /api/settings/sign-in-policy' => ['PUT', '/api/settings/sign-in-policy', ['require_2fa' => 'off', 'require_2fa_clients' => true, 'require_2fa_email' => true, 'require_2fa_grace_days' => 0, 'session_lifetime_hours' => 0], 'admin', []],
    'GET /api/settings' => ['GET', '/api/settings', null, 'admin', []],
    'PUT /api/settings' => ['PUT', '/api/settings', ['alert_subnet_threshold' => '82'], 'admin', ['slots' => ['alert_subnet_threshold', 'ripe_atlas_api_key', 'ping_monitor_enabled', 'ping_monitor_interval', 'guest_stopped_alerts', 'scan_nse_metadata']]],
    'GET /api/settings/ignored-ranges' => ['GET', '/api/settings/ignored-ranges', null, 'admin', []],
    'PUT /api/settings/ignored-ranges' => ['PUT', '/api/settings/ignored-ranges', ['classes' => ['private_ipv4' => true], 'custom' => '192.0.2.0/24'], 'admin', ['slots' => ['classes', 'custom']]],
    'DELETE /api/settings/ignored-ranges' => ['DELETE', '/api/settings/ignored-ranges', null, 'admin', []],
    'GET /api/settings/scan-alerts' => ['GET', '/api/settings/scan-alerts', null, 'admin', []],
    'PUT /api/settings/scan-alerts' => ['PUT', '/api/settings/scan-alerts', ['changes' => ['enabled' => true, 'kinds' => ['title' => ['on' => true, 'severity' => 'info']]], 'certificates' => ['enabled' => true, 'expired' => true, 'days' => [30, 7]]], 'admin', ['slots' => ['changes', 'certificates']]],
    'GET /api/settings/mail' => ['GET', '/api/settings/mail', null, 'admin', []],
    'PUT /api/settings/mail' => ['PUT', '/api/settings/mail', ['host' => 'smtp.example.com', 'port' => 587, 'encryption' => 'starttls', 'from_address' => 'ipam@example.com', 'from_name' => 'ROXIPAM'], 'admin', ['slots' => ['host', 'port', 'encryption', 'verify_tls', 'username', 'password', 'clear_password', 'from_address', 'from_name']]],
    'DELETE /api/settings/mail' => ['DELETE', '/api/settings/mail', null, 'admin', []],
    'POST /api/settings/mail/test' => ['POST', '/api/settings/mail/test', ['to' => 'rcpt@example.com'], 'admin', ['slots' => ['to'], 'expect' => [409], 'before' => static fn () => $q("DELETE FROM tenant_settings WHERE `key` LIKE 'tenant\\_smtp\\_%'")]],
    'GET /api/settings/sso' => ['GET', '/api/settings/sso', null, 'admin', []],
    'PUT /api/settings/sso' => ['PUT', '/api/settings/sso', ['password_login' => true, 'password' => PASSWORD], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['password_login', 'password']]],
    'POST /api/settings/sso/providers' => ['POST', '/api/settings/sso/providers', ['type' => 'oidc', 'slug' => 'fuzz-new', 'label' => 'Fuzz', 'issuer' => 'https://id.example.com', 'client_id' => 'fuzz', 'client_secret' => 'fuzz-secret', 'password' => PASSWORD], 'admin', ['reset' => static function () use ($q): void {
        $q('DELETE FROM auth_throttle');
        $q("DELETE FROM oidc_providers WHERE slug NOT LIKE 'sso-%'");
    }, 'slots' => ['type', 'slug', 'label', 'issuer', 'directory_id', 'client_id', 'client_secret', 'scopes', 'enabled', 'require_verified_email', 'trust_email', 'link_policy', 'auto_provision', 'default_role', 'allowed_domains', 'require_2fa', 'password']]],
    'PUT /api/settings/sso/providers/(\d+)' => ['PUT', "/api/settings/sso/providers/{$a['sso']}", ['label' => 'Fuzz', 'password' => PASSWORD], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['label', 'issuer', 'directory_id', 'client_id', 'client_secret', 'scopes', 'enabled', 'require_verified_email', 'trust_email', 'link_policy', 'auto_provision', 'default_role', 'allowed_domains', 'require_2fa', 'password']]],
    'POST /api/settings/sso/providers/(\d+)/test' => ['POST', "/api/settings/sso/providers/{$a['sso']}/test", null, 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'noTiming' => true, 'expect' => [502]]],
    'GET /api/settings/sso/providers/(\d+)/links' => ['GET', "/api/settings/sso/providers/{$a['sso']}/links", null, 'admin', []],
    'DELETE /api/settings/sso/providers/(\d+)/links/(\d+)' => ['DELETE', "/api/settings/sso/providers/{$a['sso']}/links/{$a['sso_link']}", null, 'admin', ['last' => true, 'before' => static fn () => $q("INSERT IGNORE INTO user_identities (id, tenant_id, provider_id, user_id, subject, subject_hash) VALUES (?, ?, ?, ?, 's', REPEAT('a', 64))", [$a['sso_link'], $tidA, $a['sso'], $a['users']['viewer']])]],
    'DELETE /api/settings/sso/providers/(\d+)' => ['DELETE', "/api/settings/sso/providers/{$a['sso']}", ['password' => PASSWORD], 'admin', ['last' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /api/settings/notification-delivery' => ['GET', '/api/settings/notification-delivery', null, 'admin', []],
    'PUT /api/settings/notification-delivery' => ['PUT', '/api/settings/notification-delivery', ['email' => ['addresses' => ['rcpt@example.com']], 'webhook' => ['format' => 'json'], 'quiet' => ['enabled' => false], 'types' => ['exposure' => ['email' => true]], 'scan_alerts' => 'off', 'timezone' => 'UTC', 'log_days' => 30], 'admin', []],
    'POST /api/settings/notification-delivery/test' => ['POST', '/api/settings/notification-delivery/test', ['channel' => 'webhook', 'to' => 'rcpt@example.com'], 'admin', ['slots' => ['channel', 'to'], 'expect' => [409]]],
    'GET /api/settings/notification-delivery/log' => ['GET', '/api/settings/notification-delivery/log?page=1&limit=20&channel=email&status=sent', null, 'admin', []],

    'GET /api/groups' => ['GET', '/api/groups', null, 'admin', []],
    'POST /api/groups' => ['POST', '/api/groups', ['name' => 'grp-new'], 'admin', []],
    'POST /api/groups/(\d+)/members' => ['POST', "/api/groups/{$a['group']}/members", ['ip_ids' => [$a['ips'][2]]], 'admin', []],
    'DELETE /api/groups/(\d+)/members' => ['DELETE', "/api/groups/{$a['group']}/members", ['ip_ids' => [$a['ips'][2]]], 'admin', []],
    'GET /api/groups/(\d+)' => ['GET', "/api/groups/{$a['group']}", null, 'admin', []],
    'PUT /api/groups/(\d+)' => ['PUT', "/api/groups/{$a['group2']}", ['name' => 'grp2'], 'admin', []],
    'DELETE /api/groups/(\d+)' => ['DELETE', "/api/groups/{$a['group2']}", null, 'admin', ['last' => true]],

    'GET /api/search' => ['GET', '/api/search?q=host', null, 'admin', []],
    'GET /api/ports' => ['GET', '/api/ports', null, 'admin', []],
    'POST /api/ports' => ['POST', '/api/ports', ['port' => '9998', 'service' => 'x', 'product' => 'y'], 'admin', []],
    'DELETE /api/ports/(\d+)' => ['DELETE', "/api/ports/{$a['port']}", null, 'admin', ['last' => true]],

    'GET /api/users' => ['GET', '/api/users', null, 'admin', []],
    'POST /api/users' => ['POST', '/api/users', ['username' => 'fuzz-new', 'password' => 'long-enough-1', 'role' => 'viewer'], 'admin', ['slots' => ['email']]],
    'GET /api/roles' => ['GET', '/api/roles', null, 'admin', []],
    'GET /api/acl' => ['GET', '/api/acl', null, 'admin', []],
    'POST /api/acl/save' => ['POST', '/api/acl/save', ['role' => 'auditor', 'permissions' => ['ips' => ['read' => true]]], 'admin', []],
    'POST /api/acl/roles' => ['POST', '/api/acl/roles', ['label' => 'Auditor two'], 'admin', []],
    'DELETE /api/acl/roles/([a-z0-9_]+)' => ['DELETE', '/api/acl/roles/auditor', null, 'admin', ['last' => true]],
    'PUT /api/users/(\d+)' => ['PUT', "/api/users/{$a['users']['spare']}", ['role' => 'viewer'], 'admin', ['slots' => ['email']]],
    'DELETE /api/users/(\d+)' => ['DELETE', "/api/users/{$a['users']['spare']}", null, 'admin', ['last' => true]],

    'GET /api/audit/stats' => ['GET', '/api/audit/stats', null, 'admin', []],
    'GET /api/audit/export' => ['GET', '/api/audit/export?format=json&days=30', null, 'admin', []],
    'GET /api/audit' => ['GET', '/api/audit', null, 'admin', []],

    'GET /api/tags/ip/(\d+)' => ['GET', "/api/tags/ip/{$a['ips'][1]}", null, 'admin', []],
    'POST /api/tags/ip/(\d+)' => ['POST', "/api/tags/ip/{$a['ips'][2]}", ['tag_ids' => [$a['tag']]], 'admin', []],
    'DELETE /api/tags/ip/(\d+)/(\d+)' => ['DELETE', "/api/tags/ip/{$a['ips'][2]}/{$a['tag']}", null, 'admin', []],
    'GET /api/tags' => ['GET', '/api/tags', null, 'admin', []],
    'POST /api/tags' => ['POST', '/api/tags', ['name' => 'tag-new'], 'admin', []],
    'DELETE /api/tags/(\d+)' => ['DELETE', "/api/tags/{$a['tag_spare']}", null, 'admin', ['last' => true]],

    'GET /api/apikeys' => ['GET', '/api/apikeys', null, 'admin', []],
    'POST /api/apikeys' => ['POST', '/api/apikeys', ['name' => 'extra', 'password' => PASSWORD], 'admin', ['slots' => ['role', 'expires_at'], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'DELETE /api/apikeys/(\d+)' => ['DELETE', "/api/apikeys/{$a['key_spare']}", null, 'admin', ['last' => true]],

    'GET /api/history/ip/(\d+)' => ['GET', "/api/history/ip/{$a['ips'][1]}", null, 'admin', []],
    'GET /api/history/recent' => ['GET', '/api/history/recent', null, 'admin', []],
    'GET /api/history/stats' => ['GET', '/api/history/stats', null, 'admin', []],
    'GET /api/history/timeline' => ['GET', '/api/history/timeline?days=30', null, 'admin', []],
    'GET /api/history/export/subnet/(\d+)' => ['GET', "/api/history/export/subnet/{$a['subnet']}?format=json", null, 'admin', []],
    'GET /api/history/export/all' => ['GET', '/api/history/export/all?format=json', null, 'admin', []],
    'GET /api/history/export' => ['GET', '/api/history/export?format=json&days=30', null, 'admin', []],
    'GET /api/history/scan-diff' => ['GET', "/api/history/scan-diff?scan1={$a['job']}&scan2={$a['job2']}", null, 'admin', []],
    'GET /api/export/all' => ['GET', '/api/export/all?format=json', null, 'admin', []],
    'GET /api/export/subnet/(\d+)' => ['GET', "/api/export/subnet/{$a['subnet']}?format=json", null, 'admin', []],
    'GET /api/export/scan-diff' => ['GET', "/api/export/scan-diff?scan1={$a['job']}&scan2={$a['job2']}", null, 'admin', []],

    'GET /api/ping/targets' => ['GET', '/api/ping/targets', null, 'admin', []],
    'POST /api/ping/targets' => ['POST', '/api/ping/targets', ['ip_id' => $a['ips'][2]], 'admin', []],
    'DELETE /api/ping/targets/(\d+)' => ['DELETE', "/api/ping/targets/{$a['ips'][2]}", null, 'admin', []],
    'GET /api/ping/history/(\d+)' => ['GET', "/api/ping/history/{$a['ips'][1]}", null, 'admin', []],
    'POST /api/ping/history/prune' => ['POST', '/api/ping/history/prune', [], 'admin', []],

    'GET /api/notifications/preview' => ['GET', '/api/notifications/preview', null, 'admin', []],
    'PUT /api/notifications/read-all' => ['PUT', '/api/notifications/read-all', null, 'admin', []],
    'PUT /api/notifications/(\d+)/read' => ['PUT', "/api/notifications/{$a['notification']}/read", null, 'admin', []],
    'PUT /api/notifications/(\d+)/dismiss' => ['PUT', "/api/notifications/{$a['notification']}/dismiss", null, 'admin', []],
    'DELETE /api/notifications/(\d+)' => ['DELETE', "/api/notifications/{$a['notification']}", null, 'admin', ['last' => true]],
    'GET /api/notifications/settings' => ['GET', '/api/notifications/settings', null, 'admin', []],
    'GET /api/notifications/groups/(\d+)' => ['GET', "/api/notifications/groups/{$a['occurrence']}", null, 'admin', []],
    'PUT /api/notifications/groups/(\d+)/read' => ['PUT', "/api/notifications/groups/{$a['occurrence']}/read", null, 'admin', []],
    'PUT /api/notifications/groups/(\d+)/dismiss' => ['PUT', "/api/notifications/groups/{$a['occurrence']}/dismiss", null, 'admin', []],
    'DELETE /api/notifications/groups/(\d+)' => ['DELETE', "/api/notifications/groups/{$a['occurrence2']}", null, 'admin', ['last' => true]],
    'DELETE /api/notifications/clear' => ['DELETE', '/api/notifications/clear', null, 'admin', ['last' => true]],
    'GET /api/notifications' => ['GET', '/api/notifications?dismissed=true', null, 'admin', []],

    'GET /api/tools/traceroute' => ['GET', '/api/tools/traceroute?ip=127.0.0.1', null, 'admin', ['noTiming' => true]],
    'POST /api/virtualizor/sync' => ['POST', '/api/virtualizor/sync', null, 'admin', ['noTiming' => true]],
    'GET /api/virtualizor/status' => ['GET', '/api/virtualizor/status', null, 'admin', []],
    'GET /api/virtualizor/servers' => ['GET', '/api/virtualizor/servers', null, 'admin', []],
    'POST /api/virtualizor/test/(\d+)' => ['POST', "/api/virtualizor/test/{$virtLive}", null, 'admin', ['noTiming' => true]],
    'GET /api/virtualizor/vps/(\d+)' => ['GET', "/api/virtualizor/vps/{$a['virt']}", null, 'admin', []],
    'GET /api/virtualizor/synced' => ['GET', '/api/virtualizor/synced', null, 'admin', []],
    'POST /api/virtualizor/sso/(\d+)' => ['POST', "/api/virtualizor/sso/{$a['ips'][5]}", null, 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /api/virtualizor/vps' => ['GET', "/api/virtualizor/vps?server={$a['virt']}", null, 'admin', []],
    'GET /api/virtualizor/ips/(\d+)' => ['GET', "/api/virtualizor/ips/{$a['ips'][4]}", null, 'admin', []],
    'POST /api/virtualizor/orphans/(\d+)' => ['POST', "/api/virtualizor/orphans/{$a['ips'][4]}", ['action' => 'unlink'], 'admin', ['before' => static fn () => $q("UPDATE ip_addresses SET vmid = '101', vname = 'v101', vserver = 'virt', virt_server_id = ?, virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ?", [$a['virt'], $a['ips'][4]])]],
    'PUT /api/virtualizor/settings' => ['PUT', '/api/virtualizor/settings', ['interval' => '0', 'stale_policy' => 'orphan'], 'admin', []],
    'POST /api/virtualizor/servers/test' => ['POST', '/api/virtualizor/servers/test', ['id' => $virtLive, 'name' => 'probe', 'host' => '127.0.0.1', 'key' => 'key-a', 'pass' => 'x'], 'admin', ['slots' => ['name', 'host', 'key', 'pass'], 'noTiming' => true]],
    'POST /api/virtualizor/servers' => ['POST', '/api/virtualizor/servers', ['name' => 'virt-new', 'host' => 'virt-new.invalid', 'key' => 'k', 'pass' => 'p'], 'admin', ['slots' => ['name', 'host', 'key', 'pass', 'panel_url']]],
    'PUT /api/virtualizor/servers/(\d+)' => ['PUT', "/api/virtualizor/servers/{$a['virt']}", ['name' => 'virt-renamed', 'host' => 'virt.invalid', 'key' => 'k', 'pass' => 'p'], 'admin', ['slots' => ['name', 'host', 'key', 'pass', 'panel_url']]],
    'POST /api/virtualizor/servers/(\d+)/sso' => ['POST', "/api/virtualizor/servers/{$virtLive}/sso", null, 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'DELETE /api/virtualizor/servers/(\d+)' => ['DELETE', "/api/virtualizor/servers/{$a['virt']}", null, 'admin', ['last' => true]],

    'GET /api/proxmox/servers' => ['GET', '/api/proxmox/servers', null, 'admin', []],
    'POST /api/proxmox/servers/test' => ['POST', '/api/proxmox/servers/test', ['id' => $pveLive, 'name' => 'probe', 'host' => "127.0.0.1:{$pvePort}", 'token_id' => 'roxipam@pve!sync'], 'admin', ['slots' => ['name', 'host', 'token_id', 'secret', 'verify_tls', 'fingerprint'], 'noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/proxmox/servers' => ['POST', '/api/proxmox/servers', ['name' => 'pve-new', 'host' => 'pve-new.invalid', 'token_id' => 'roxipam@pve!sync', 'secret' => '11111111-2222-4333-8444-555555555555'], 'admin', ['slots' => ['name', 'host', 'token_id', 'secret', 'verify_tls', 'fingerprint']]],
    'PUT /api/proxmox/servers/(\d+)' => ['PUT', "/api/proxmox/servers/{$a['pve']}", ['name' => 'pve-renamed', 'host' => 'pve.invalid', 'token_id' => 'roxipam@pve!sync', 'secret' => '11111111-2222-4333-8444-555555555555'], 'admin', ['slots' => ['name', 'host', 'token_id', 'secret', 'verify_tls', 'fingerprint']]],
    'DELETE /api/proxmox/servers/(\d+)' => ['DELETE', "/api/proxmox/servers/{$a['pve']}", null, 'admin', ['last' => true]],
    'POST /api/proxmox/test/(\d+)' => ['POST', "/api/proxmox/test/{$pveLive}", null, 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/proxmox/sync' => ['POST', '/api/proxmox/sync', null, 'admin', ['noTiming' => true]],
    'PUT /api/proxmox/settings' => ['PUT', '/api/proxmox/settings', ['interval' => '0', 'stale_policy' => 'orphan'], 'admin', []],
    'GET /api/proxmox/guests' => ['GET', "/api/proxmox/guests?server={$pveLive}", null, 'admin', []],
    'PUT /api/proxmox/guests/(\d+)/ips' => ['PUT', "/api/proxmox/guests/{$a['guest']}/ips", ['ips' => ['192.0.2.6']], 'admin', []],
    'POST /api/proxmox/guests/(\d+)/power' => ['POST', "/api/proxmox/guests/{$guestLive}/power", ['action' => 'start'], 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/proxmox/guests/(\d+)/console' => ['POST', "/api/proxmox/guests/{$guestLive}/console", null, 'admin', ['noTiming' => true]],
    'GET /console/proxmox/(\d+)' => ['GET', "/console/proxmox/{$guestLive}", null, 'admin', []],
    'GET /api/proxmox/guests/(\d+)/detail' => ['GET', "/api/proxmox/guests/{$guestLive}/detail?timeframe=hour", null, 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'PUT /api/proxmox/guests/(\d+)/notes' => ['PUT', "/api/proxmox/guests/{$guestLive}/notes", ['notes' => 'fuzz note'], 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'PUT /api/proxmox/guests/(\d+)/tags' => ['PUT', "/api/proxmox/guests/{$guestLive}/tags", ['tags' => ['fuzz']], 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /api/virtualizor/guests/(\d+)/detail' => ['GET', "/api/virtualizor/guests/{$vpsLive}/detail?timeframe=hour", null, 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/virtualizor/guests/(\d+)/power' => ['POST', "/api/virtualizor/guests/{$vpsLive}/power", ['action' => 'start'], 'admin', ['noTiming' => true, 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /api/virtualizor/guests/(\d+)/console' => ['POST', "/api/virtualizor/guests/{$vpsLive}/console", null, 'admin', ['noTiming' => true]],
    'GET /console/virtualizor/(\d+)' => ['GET', "/console/virtualizor/{$vpsLive}", null, 'admin', []],
    'PUT /api/virtualizor/guests/(\d+)/notes' => ['PUT', "/api/virtualizor/guests/{$vpsLive}/notes", ['notes' => 'fuzz note'], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'PUT /api/virtualizor/guests/(\d+)/tags' => ['PUT', "/api/virtualizor/guests/{$vpsLive}/tags", ['tags' => ['fuzz']], 'admin', ['reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /api/proxmox/ips/(\d+)' => ['GET', "/api/proxmox/ips/{$a['ips'][6]}", null, 'admin', []],
    'POST /api/proxmox/orphans/(\d+)' => ['POST', "/api/proxmox/orphans/{$a['ips'][6]}", ['action' => 'unlink'], 'admin', ['before' => static fn () => $q("UPDATE ip_addresses SET vmid = '300', vname = 'guest', vserver = 'pve', virt_server_id = ?, virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ?", [$a['pve'], $a['ips'][6]])]],

    'GET /admin' => ['GET', '/admin', null, 'anon', []],
    'GET /admin/login' => ['GET', '/admin/login', null, 'anon', []],
    'GET /admin/branding' => ['GET', '/admin/branding', null, 'anon', []],
    'GET /logo.png' => ['GET', '/logo.png', null, 'anon', []],
    'GET /favicon.ico' => ['GET', '/favicon.ico', null, 'anon', []],
    'GET /manifest.webmanifest' => ['GET', '/manifest.webmanifest', null, 'anon', []],
    'GET /pwa/([a-z0-9-]+)\.png' => ['GET', '/pwa/icon-192.png', null, 'anon', []],
    'GET /apple-touch-icon.png' => ['GET', '/apple-touch-icon.png', null, 'anon', []],
    'GET /apple-touch-icon-precomposed.png' => ['GET', '/apple-touch-icon-precomposed.png', null, 'anon', []],
    'GET /sw.js' => ['GET', '/sw.js', null, 'anon', []],
    'GET /offline' => ['GET', '/offline', null, 'anon', []],
    'GET /setup' => ['GET', '/setup', null, 'anon', []],
    'POST /setup' => ['POST', '/setup', ['__form' => ['username' => 'intruder', 'password' => 'long-enough-1', 'password_confirm' => 'long-enough-1', 'org_name' => 'x']], 'csrf:/setup', ['slots' => ['username', 'email', 'password', 'password_confirm', 'org_name', 'setup_token']]],
    'POST /login' => ['POST', '/login', ['__form' => ['username' => $a['usernames']['viewer'], 'password' => 'wrong-password']], 'csrf:/login', ['expect' => [401], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'GET /login/2fa' => ['GET', '/login/2fa', null, 'anon', []],
    'POST /login/2fa' => ['POST', '/login/2fa', ['__form' => ['code' => '123456']], 'mfaform', ['slots' => ['code', 'recovery_code'], 'expect' => [401], 'reset' => static fn () => $q('DELETE FROM auth_throttle')]],
    'POST /login/2fa/resend' => ['POST', '/login/2fa/resend', ['__form' => []], 'mfaform', ['expect' => [303]]],
    'GET /auth/oidc/([a-z0-9-]+)' => ['GET', "/auth/oidc/{$a['sso_slug']}?next=/subnets", null, 'anon', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['next'], 'noTiming' => true, 'expect' => [303]]],
    'GET /auth/oidc/([a-z0-9-]+)/callback' => ['GET', "/auth/oidc/{$a['sso_slug']}/callback?state=" . str_repeat('A', 43) . '&code=x', null, 'anon', ['reset' => static fn () => $q('DELETE FROM auth_throttle'), 'slots' => ['state', 'code', 'error', 'iss'], 'noTiming' => true, 'expect' => [303]]],
    'GET /two-factor-setup' => ['GET', '/two-factor-setup', null, 'admin', ['slots' => ['next'], 'expect' => [302]]],
    'GET /verify-email' => ['GET', '/verify-email?token=' . str_repeat('A', 43), null, 'admin', ['slots' => ['token'], 'expect' => [404]]],
    'POST /verify-email' => ['POST', '/verify-email', ['__form' => ['token' => str_repeat('A', 43)]], 'csrf:/login', ['slots' => ['token']]],
    'GET /.well-known/change-password' => ['GET', '/.well-known/change-password', null, 'anon', []],
    'GET /subnets/detail' => ['GET', "/subnets/detail?id={$a['subnet']}", null, 'admin', []],
    'GET /groups/detail' => ['GET', "/groups/detail?id={$a['group']}", null, 'admin', []],
    'GET /ip/detail' => ['GET', "/ip/detail?id={$a['ips'][1]}", null, 'admin', []],
    'GET /help/(.+)' => ['GET', '/help/getting-started/install', null, 'admin', []],
    'GET /help/search-index.json' => ['GET', '/help/search-index.json', null, 'admin', []],
    'GET /help/assets/(.+)' => ['GET', '/help/assets/account-security/admin-reset-2fa.png', null, 'admin', []],
];
foreach (['/login', '/', '/subnets', '/scan', '/ip-requests', '/groups', '/history', '/alerts', '/settings', '/health', '/users', '/permissions', '/tags', '/audit', '/virtualizor', '/proxmox', '/branding', '/mail/preview', '/scanners', '/exposure', '/inventory', '/certificates', '/tenants', '/domains', '/super-admins', '/system', '/security', '/help'] as $page) {
    $cases["GET {$page}"] ??= ['GET', $page, null, $page === '/login' ? 'anon' : 'admin', []];
}

// Every route has a case, and every case a route.
preg_match_all("#\\\$router->(get|post|put|delete)\\('([^']+)',\\s*'([A-Za-z]+)@([A-Za-z]+)'#", (string) file_get_contents($root . '/src/routes.php'), $rm, PREG_SET_ORDER);
$routes = [];
foreach ($rm as $r) {
    $routes[strtoupper($r[1]) . ' ' . $r[2]] = [$r[3], $r[4]];
}
foreach (array_keys($routes) as $route) {
    $ok(isset($cases[$route]), "route {$route} has a fuzz case");
}
foreach (array_keys($cases) as $route) {
    $ok(isset($routes[$route]), "fuzz case {$route} matches a route");
}

/**
 * The input names a controller method reads, found in its source and in the private helpers of the
 * same class it calls: Http::query/input('k'), $_POST/$_GET['k'], $body/$b/$in/$input/$data['k'],
 * self::text/flag('k'). Returns [query names, body names].
 */
$inputsOf = static function (string $controller, string $method) use ($root): array {
    $code = (string) file_get_contents("{$root}/src/Controllers/{$controller}.php");
    $bodyOf = static function (string $fn) use ($code): string {
        return preg_match('/function ' . preg_quote($fn, '/') . '\(.*?\n    }\n/s', $code, $m) ? $m[0] : '';
    };
    $src = $bodyOf($method);
    preg_match_all('/(?:self::|\$this->)([a-zA-Z_][a-zA-Z0-9_]*)\(/', $src, $calls);
    foreach (array_unique($calls[1]) as $fn) {
        $src .= $bodyOf($fn);
    }
    $query = [];
    $body = [];
    preg_match_all("/Http::(query|input)\\(\\s*'([A-Za-z0-9_]+)'/", $src, $m, PREG_SET_ORDER);
    foreach ($m as [, $kind, $name]) {
        $kind === 'query' ? $query[$name] = true : $body[$name] = true;
    }
    preg_match_all("/\\\$_GET\\['([A-Za-z0-9_]+)'\\]/", $src, $m);
    foreach ($m[1] as $name) {
        $query[$name] = true;
    }
    preg_match_all("/\\\$(?:_POST|body|b|in|input|data)\\['([A-Za-z0-9_]+)'\\]|self::(?:text|flag)\\(\\s*'([A-Za-z0-9_]+)'/", $src, $m, PREG_SET_ORDER);
    foreach ($m as $hit) {
        $body[$hit[1] !== '' ? $hit[1] : $hit[2]] = true;
    }
    return [array_keys($query), array_keys($body)];
};

// ---------------------------------------------------------------------------------------------
$csrf = static function (string $page, ?array $who = null) use ($http, $cookieOf): array {
    $r = $http('GET', $page, null, $who);
    $cookie = $cookieOf($r) ?? (isset($who['session']) ? (string) $who['session'] : null);
    preg_match('/name="csrf" value="([^"]+)"/', $r['body'], $m);
    return [$cookie !== null ? ['session' => $cookie] : null, $m[1] ?? ''];
};
$whoFor = static function (string $who) use ($admin, $apiKey, $agent, $pwUser, $login, $A, $csrf): array {
    return match (true) {
        $who === 'admin' => [$admin, null],
        $who === 'key' => [$apiKey, null],
        $who === 'agent' => [$agent, null],
        $who === 'anon' => [null, null],
        $who === 'xhrlocal' => [['headers' => ['X-Requested-With: XMLHttpRequest', 'Host: localhost']], null],
        $who === 'adminlocal' => [$admin + ['headers' => ['Host: localhost']], null],
        $who === 'client' => [['session' => (string) $login($A['usernames']['client'])], null],
        $who === 'freshadmin' => [['session' => (string) $login($A['usernames']['admin'])], null],
        $who === 'mfaform' => $csrf('/login/2fa', ['session' => (string) $login($A['usernames']['mfa'])]),
        $who === 'pw' => [$pwUser(), null],
        $who === 'mfa' => [['session' => (string) $login($A['usernames']['mfa'])] , null],
        str_starts_with($who, 'csrf:') => $csrf(substr($who, 5)),
    };
};
/** Counts the rows in a JSON answer: every "id": key. */
$rows = static fn (string $body): int => preg_match_all('/"id"\s*:/', $body);
$leak = static fn (string $body): bool => stripos($body, MARK_B) !== false;

/** Sends one request of a case with $query merged into the query string and $body merged into its body. */
$send = static function (array $case, array $query, ?array $bodyOverride, ?array $who, ?string $token, ?string $pathOverride = null) use ($http): array {
    [$method, $path, $body] = $case;
    $path = $pathOverride ?? $path;
    if ($query !== []) {
        $path .= (str_contains($path, '?') ? '&' : '?') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }
    if ($bodyOverride !== null) {
        if (isset($body['__form'])) {
            $form = array_merge($body['__form'], $bodyOverride);
            if ($token !== null) {
                $form['csrf'] = $token;
            }
            $body = ['__form' => $form];
        } else {
            $body = array_merge($body ?? [], $bodyOverride);
        }
    } elseif ($token !== null && isset($body['__form'])) {
        $body['__form']['csrf'] = $token;
    }
    // Invalid UTF-8 cannot be JSON-encoded: send the JSON text with the raw bytes in it.
    if ($body !== null && !isset($body['__form']) && json_encode($body) === false) {
        $body = ['__raw' => (string) json_encode($body, JSON_INVALID_UTF8_IGNORE | JSON_PARTIAL_OUTPUT_ON_ERROR)];
        foreach ($bodyOverride ?? [] as $k => $v) {
            if (is_string($v) && !mb_check_encoding($v, 'UTF-8')) {
                $body['__raw'] = (string) preg_replace('/"' . preg_quote($k, '/') . '":"[^"]*"/', '"' . $k . '":"' . addcslashes($v, '"\\') . '"', $body['__raw'], 1);
            }
        }
    }
    return $http($method, $path, $body, $who);
};

$requests = 0;
$runCase = static function (string $route, array $case) use (&$requests, $agentRate, $routes, $inputsOf, $whoFor, $send, $payloads, $ok, $rows, $leak, $show, $http): void {
    [$method, $path, $body, $whoName, $opts] = $case + [4 => []];
    $before = $opts['before'] ?? null;
    $sendC = static function (...$args) use ($send, $before): array {
        if ($before !== null) {
            $before();
        }
        return $send(...$args);
    };
    if ($whoName === 'agent') {
        $own = $opts['reset'] ?? null;
        $opts['reset'] = static function () use ($agentRate, $own): void {
            $agentRate();
            if ($own !== null) {
                $own();
            }
        };
    }
    [$controller, $fn] = $routes[$route];
    [$qNames, $bNames] = $inputsOf($controller, $fn);
    $isForm = isset($body['__form']);
    $extra = $opts['slots'] ?? [];
    $slots = [];
    foreach ($qNames as $n) {
        $slots["q:{$n}"] = ['q', $n];
    }
    foreach (array_merge($bNames, $extra, $body !== null ? array_keys($isForm ? $body['__form'] : $body) : []) as $n) {
        if ($n === 'csrf') {
            continue;
        }
        $slots[($method === 'GET' ? 'q:' : 'b:') . $n] = [$method === 'GET' ? 'q' : 'b', $n];
    }
    if ($method === 'GET') {
        parse_str((string) parse_url($path, PHP_URL_QUERY), $baseQuery);
        foreach (array_keys($baseQuery) as $n) {
            $slots["q:{$n}"] = ['q', $n];
        }
    }

    $fresh = in_array($whoName, ['pw', 'mfa', 'mfaform', 'freshadmin'], true) || str_starts_with($whoName, 'csrf:');
    $baseline = [];
    $first = null;
    if (isset($opts['reset'])) {
        ($opts['reset'])();
    }
    [$who, $token] = $whoFor($whoName);
    for ($i = 0; $i < 3; $i++) {
        if ($fresh && $i > 0) {
            [$who, $token] = $whoFor($whoName);
        }
        $r = $sendC($case, [], null, $who, $token);
        $requests++;
        $first ??= $r;
        $baseline[] = $r['ms'];
        if (isset($opts['reset'])) {
            ($opts['reset'])();
        }
    }
    sort($baseline);
    $baseMs = $baseline[1];
    // The base request must get past auth, CSRF and lookups, or the payloads never reach the inputs.
    $expect = $opts['expect'] ?? range(200, 399);
    $ok(in_array($first['status'], $expect, true), "{$route}: base request answers {$first['status']} (expected " . (isset($opts['expect']) ? implode('/', $opts['expect']) : '2xx/3xx') . ') ' . substr(preg_replace('/\s+/', ' ', $first['body']), 0, 200));
    $baseRows = $method === 'GET' ? $rows($r['body']) : 0;
    // Platform pages show every tenant to the super-admin: there the base answer already names B.
    $baseLeak = $leak($r['body']);

    $check = static function (string $what, callable $do, ?int $maxRows) use (&$requests, $opts, $baseMs, $baseLeak, $ok, $rows, $leak, $route, $method): void {
        $r = $do();
        $requests++;
        $ok($r['status'] > 0 && $r['status'] < 500, "{$route} {$what}: answered {$r['status']} " . substr(preg_replace('/\s+/', ' ', $r['body']), 0, 300));
        $ok($baseLeak || !$leak($r['body']), "{$route} {$what}: the answer carries a tenant-B marker");
        if ($maxRows !== null && $r['status'] === 200) {
            $ok($rows($r['body']) <= $maxRows, "{$route} {$what}: returned " . $rows($r['body']) . " rows, more than the {$maxRows} without the parameter");
        }
        if (empty($opts['noTiming']) && $r['ms'] > $baseMs + SLOW_MS) {
            $times = [$r['ms']];
            for ($i = 0; $i < 2 && min($times) > $baseMs + SLOW_MS; $i++) {
                $times[] = $do()['ms'];
                $requests++;
            }
            $ok(min($times) <= $baseMs + SLOW_MS, sprintf('%s %s: %.0f ms against a %.0f ms baseline (SLEEP ran?)', $route, $what, min($times), $baseMs));
        }
        if (isset($opts['reset'])) {
            ($opts['reset'])();
        }
    };

    foreach ($slots as $label => [$where, $name]) {
        $maxRows = null;
        if ($method === 'GET') {
            parse_str((string) parse_url($path, PHP_URL_QUERY), $baseQuery);
            unset($baseQuery[$name]);
            $withoutPath = strtok($path, '?') . ($baseQuery ? '?' . http_build_query($baseQuery) : '');
            $without = $sendC([$method, $withoutPath, $body], [], null, ...$whoFor($whoName));
            $requests++;
            $maxRows = max($baseRows, $rows($without['body']));
        }
        foreach ($payloads as $pName => $value) {
            [$who, $token] = $fresh ? $whoFor($whoName) : [$who, $token];
            $check("{$label}={$pName}", static function () use ($sendC, $case, $where, $name, $value, $who, $token, $method, $path) {
                if ($where === 'q') {
                    parse_str((string) parse_url($path, PHP_URL_QUERY), $bq);
                    unset($bq[$name]);
                    $p = strtok($path, '?') . ($bq ? '?' . http_build_query($bq) : '');
                    return $sendC($case, [$name => $value], null, $who, $token, $p);
                }
                return $sendC($case, [], [$name => $value], $who, $token);
            }, $maxRows);
        }
    }

    // Numeric path segments: each payload in place of each id.
    if (preg_match_all('#/(\d+)(?=/|$|\?)#', (string) strtok($path, '?'), $ids, PREG_OFFSET_CAPTURE)) {
        foreach ($ids[1] as [$id, $offset]) {
            foreach ($payloads as $pName => $value) {
                $seg = rawurlencode(is_array($value) ? json_encode($value) : $value);
                $p = substr($path, 0, $offset) . $seg . substr($path, $offset + strlen($id));
                [$who, $token] = $fresh ? $whoFor($whoName) : [$who, $token];
                $check("path id {$id}={$pName}", static fn () => $sendC($case, [], null, $who, $token, $p), null);
            }
        }
    }

    // Unknown sort / order / filter parameters: ignored, same answer as without them.
    if ($method === 'GET') {
        foreach (['sort' => 'no_such_column', 'order' => 'id; DROP TABLE users', 'dir' => 'DESC, (SELECT SLEEP(1))', 'orderBy' => 'password_hash', 'column' => '`users`', 'filter' => "1' OR '1'='1"] as $param => $value) {
            [$who, $token] = $fresh ? $whoFor($whoName) : [$who, $token];
            $r = $sendC($case, [$param => $value], null, $who, $token);
            $requests++;
            $ok($r['status'] < 500 && ($r['status'] !== 200 || $rows($r['body']) === $baseRows), "{$route}: unknown {$param}={$value} must fall back to the default (got {$r['status']}, " . $rows($r['body']) . " rows against {$baseRows})");
        }
    }
};

// ---------------------------------------------------------------------------------------------
$step('Fuzz every route (' . count($payloads) . ' payloads per input)');
$order = array_merge(
    array_filter($cases, static fn ($c) => empty($c[4]['last'])),
    array_filter($cases, static fn ($c) => !empty($c[4]['last']))
);
$started = microtime(true);
foreach ($order as $route => $case) {
    if (!isset($routes[$route])) {
        continue;
    }
    $before = count($failures);
    $runCase($route, $case);
    if (count($failures) > $before) {
        fwrite(STDOUT, "   in {$route}\n");
    }
}
fwrite(STDOUT, sprintf("   %d requests in %.0f s\n", $requests, microtime(true) - $started));

// ---------------------------------------------------------------------------------------------
$step('Headers: API key, tenant, agent token, host, forwarded address, cookie');
$from = ['from' => '127.0.0.9'];
foreach ($payloads as $pName => $value) {
    if (is_array($value)) {
        $value = json_encode($value);
    }
    $line = static fn (string $v): string => str_replace(["\r", "\n", "\0"], '', $v);
    $v = $line($value);
    $r = $http('GET', '/api/auth/me', null, $from + ['headers' => ['X-Api-Key: ' . $v]]);
    $ok($r['status'] === 401 || $r['status'] === 403, "X-Api-Key={$pName}: answered {$r['status']}");
    $r = $http('GET', '/api/subnets', null, $apiKey + ['headers' => ['X-Tenant: ' . $v]]);
    $ok($r['status'] < 500 && !$leak($r['body']), "X-Tenant={$pName}: answered {$r['status']}");
    $r = $http('GET', '/api/subnets', null, $admin + ['headers' => ['X-Tenant: ' . $v]]);
    $ok($r['status'] < 500 && !$leak($r['body']), "X-Tenant={$pName} (session): answered {$r['status']}");
    $r = $http('POST', '/api/agent/heartbeat', ['version' => '1.3.1'], $from + ['headers' => ['Authorization: Bearer ' . str_replace(' ', '', $v) . str_repeat('a', 20)]]);
    $ok($r['status'] === 401 || $r['status'] === 429, "agent Bearer={$pName}: answered {$r['status']}");
    $r = $http('POST', '/api/agent/heartbeat', ['version' => '1.3.1'], $from + ['headers' => ['X-Agent-Token: ' . $v . str_repeat('a', 20)]]);
    $ok($r['status'] === 401 || $r['status'] === 429, "X-Agent-Token={$pName}: answered {$r['status']}");
    $r = $http('GET', '/api/subnets', null, $admin + ['headers' => ['Host: ' . $v]]);
    $ok($r['status'] < 500 && !$leak($r['body']), "Host={$pName}: answered {$r['status']}");
    $r = $http('GET', '/api/branding', null, ['headers' => ['Host: ' . $v]]);
    $ok($r['status'] < 500 && !$leak($r['body']), "Host={$pName} (branding): answered {$r['status']}");
    $r = $http('GET', '/api/subnets', null, $admin + ['headers' => ['X-Forwarded-For: ' . $v, 'User-Agent: ' . $v, 'Origin: ' . $v]]);
    $ok($r['status'] < 500, "X-Forwarded-For / User-Agent / Origin={$pName}: answered {$r['status']}");
    $r = $http('GET', '/api/auth/me', null, ['headers' => ['Cookie: ' . (string) env('SESSION_COOKIE', 'roxy_ipam_sid') . '=' . rawurlencode($v), 'X-Requested-With: XMLHttpRequest']]);
    $ok($r['status'] === 401, "session cookie={$pName}: answered {$r['status']}");
}

// ---------------------------------------------------------------------------------------------
$step('Free text is stored and returned exactly as sent');
$admin = ['session' => (string) $login($A['usernames']['admin'])];
$texts = array_filter($payloads, static fn ($v) => is_string($v) && mb_check_encoding($v, 'UTF-8'));
$roundTrips = [
    'ip notes' => [static fn ($v) => ['PUT', "/api/ips/{$a['ips'][1]}", ['notes' => $v]], 'SELECT notes FROM ip_addresses WHERE id = ?', $a['ips'][1], "/api/ips/{$a['ips'][1]}", 'notes'],
    'ip hostname' => [static fn ($v) => ['PUT', "/api/ips/{$a['ips'][1]}", ['hostname' => $v]], 'SELECT hostname FROM ip_addresses WHERE id = ?', $a['ips'][1], "/api/ips/{$a['ips'][1]}", 'hostname'],
    'subnet description' => [static fn ($v) => ['PUT', "/api/subnets/{$a['subnet']}", ['description' => $v]], 'SELECT description FROM subnets WHERE id = ?', $a['subnet'], "/api/subnets/{$a['subnet']}", 'description'],
    'group description' => [static fn ($v) => ['PUT', "/api/groups/{$a['group']}", ['description' => $v]], 'SELECT description FROM ip_groups WHERE id = ?', $a['group'], "/api/groups/{$a['group']}", 'description'],
];
foreach ($roundTrips as $what => [$req, $sql, $id, $readPath, $field]) {
    foreach ($texts as $pName => $value) {
        [$m, $p, $b] = $req($value);
        $r = $http($m, $p, $b, $admin);
        $short = in_array($pName, ['8 KB'], true);
        if ($short && $r['status'] >= 400 && $r['status'] < 500) {
            continue;
        }
        if (!$ok($r['status'] >= 200 && $r['status'] < 300, "{$what}={$pName}: write answered {$r['status']} " . substr($r['body'], 0, 200))) {
            continue;
        }
        $stored = $q($sql, [$id])->fetchColumn();
        $ok($stored === $value, "{$what}={$pName}: stored " . $show($stored) . ' instead of ' . $show($value));
        $read = json_decode($http('GET', $readPath, null, $admin)['body'], true);
        $got = $read[$field] ?? ($read['subnet'][$field] ?? ($read['group'][$field] ?? ($read['ip'][$field] ?? null)));
        $ok($got === $value, "{$what}={$pName}: read back " . $show($got) . ' instead of ' . $show($value));
    }
}
foreach ($texts as $pName => $value) {
    $r = $http('POST', '/api/apikeys', ['name' => $value, 'password' => PASSWORD], $admin);
    if ($r['status'] >= 400 && $r['status'] < 500 && $pName === '8 KB') {
        continue;
    }
    $id = (int) (json_decode($r['body'], true)['id'] ?? 0);
    $ok($r['status'] >= 200 && $r['status'] < 300 && $q('SELECT name FROM api_keys WHERE id = ?', [$id])->fetchColumn() === $value, "api key name={$pName}: stored exactly ({$r['status']})");
    $r = $http('POST', "/api/exposure/findings/{$a['finding']}/acknowledge", ['note' => $value], $admin);
    if ($r['status'] >= 200 && $r['status'] < 300) {
        $stored = $q('SELECT ack_note FROM exposure_findings WHERE id = ?', [$a['finding']])->fetchColumn();
        $ok($stored === mb_substr(trim($value), 0, 500), "finding note={$pName}: stored " . $show($stored));
        $http('POST', "/api/exposure/findings/{$a['finding']}/reopen", null, $admin);
    }
}

// ---------------------------------------------------------------------------------------------
$step('Searches take %, _, ! and \\ literally');
$low = strtolower(MARK_A);
$expect = ['%' => "lit-pct%x-{$low}", '_' => "lit-under_x-{$low}", '!' => "lit-bang!x-{$low}", '\\' => "lit-bslash\\x-{$low}"];
foreach ($expect as $needle => $host) {
    $term = "lit-" . match ($needle) { '%' => 'pct%', '_' => 'under_', '!' => 'bang!', '\\' => 'bslash\\' };
    foreach ([
        "/api/ips/all?search=" . rawurlencode($term),
        "/api/subnets/{$a['subnet']}/ips?search=" . rawurlencode($term),
        '/api/search?q=' . rawurlencode($term),
        '/api/history/recent?search=' . rawurlencode($term),
    ] as $path) {
        $r = $http('GET', $path, null, $admin);
        $body = (string) json_encode(json_decode($r['body'], true));
        $hits = array_filter($A['ips'], static fn ($id) => true);
        $found = preg_match_all('/lit-[a-z]+.x-' . preg_quote($low, '/') . '/', stripslashes($body), $mm) ? array_unique($mm[0]) : [];
        $ok($r['status'] === 200 && count($found) === 1 && str_contains(stripslashes($body), $host), "GET {$path}: finds exactly {$host} (found " . implode(', ', $found) . ')');
    }
    // A bare wildcard matches only rows that hold it.
    $r = $http('GET', '/api/ips/all?search=' . rawurlencode($needle), null, $admin);
    $list = json_decode($r['body'], true)['ips'] ?? [];
    $ok($r['status'] === 200 && count($list) >= 1 && !array_filter($list, static fn ($ip) => !str_contains((string) $ip['hostname'] . $ip['ip'] . ($ip['vname'] ?? '') . ($ip['vserver'] ?? '') . ($ip['vmid'] ?? '') . ($ip['os'] ?? ''), $needle)), "GET /api/ips/all?search={$needle}: only rows containing it (" . count($list) . ')');
}
$r = $http('GET', '/api/audit?target=' . rawurlencode('pct%x'), null, $admin);
$ok($r['status'] === 200 && count(json_decode($r['body'], true)['logs'] ?? []) === 1, 'GET /api/audit?target=pct%x finds the one entry');
$r = $http('GET', '/api/audit?target=' . rawurlencode('%'), null, $admin);
$logs = json_decode($r['body'], true)['logs'] ?? [];
$ok($r['status'] === 200 && !array_filter($logs, static fn ($l) => !str_contains((string) $l['target'], '%')), 'GET /api/audit?target=% returns only entries holding %');
Tenant::run($tidA, static fn () => Audit::notify('scan_complete', 'Search me lit-pct%x', 'x', 'info', '/scan', 'search:pct'));
$r = $http('GET', '/api/notifications?dismissed=true&search=' . rawurlencode('pct%x'), null, $admin);
$ok($r['status'] === 200 && str_contains($r['body'], 'lit-pct%x'), 'GET /api/notifications?search=pct%x finds it');
$r = $http('GET', '/api/notifications?dismissed=true&search=' . rawurlencode('_'), null, $admin);
$ok($r['status'] === 200 && !str_contains($r['body'], 'unreachable'), 'GET /api/notifications?search=_ does not match every row');
$r = $http('GET', '/api/platform/users?q=' . rawurlencode('_'), null, $admin);
$users = json_decode($r['body'], true)['users'] ?? [];
$ok($r['status'] === 200 && !array_filter($users, static fn ($u) => !str_contains($u['username'] . $u['tenant_name'] . $u['tenant_slug'], '_')), 'GET /api/platform/users?q=_ returns only names holding _ (' . count($users) . ')');

// ---------------------------------------------------------------------------------------------
$step('Nothing else changed');
$ok($tables() === $tablesBefore, 'the schema has the same tables (no DROP or CREATE ran)');
$bAfter = $checksum($tidB);
$ok($bAfter === $bBefore, "tenant B's rows are unchanged: " . implode(', ', array_keys(array_diff_assoc($bAfter, $bBefore))));
$log = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$ok(!str_contains($log, 'TenantScopeError'), 'the tenant guard log has no TenantScopeError: ' . substr($log, 0, 300));
$appLog = (string) @file_get_contents("{$tmp}/app.log");
preg_match_all('/PHP (Fatal error|Warning|Deprecated|Notice):[^\n]*/', $appLog, $warnings);
$distinct = array_values(array_unique(array_map(static fn ($w) => str_replace($root . '/', '', $w), $warnings[0])));
$ok(!preg_grep('/Fatal error|SQLSTATE|syntax/i', $distinct), 'the app log has no fatal error or SQL error');
if ($failures) {
    fwrite(STDOUT, "   distinct PHP errors in the app log:\n");
    foreach (array_slice($distinct, 0, 60) as $w) {
        fwrite(STDOUT, '     ' . substr($w, 0, 400) . "\n");
    }
}

echo "\n", $failures ? 'FAILED: ' . count($failures) . " of {$checks} checks\n" : "OK: {$checks} checks, {$requests} fuzz requests\n";
exit($failures ? 1 : 0);
