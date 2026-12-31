<?php

declare(strict_types=1);

/*
 * Tenant isolation suite (multi-tenancy phase 2).
 *
 * Builds two tenants holding the same CIDR, the same IPs, the same group, tag and role names,
 * then drives the real app (php -S with public/index.php) as every tenant-A role, by session
 * and by API key, against every route in src/routes.php with tenant B's ids, and checks:
 *   - no response is a 5xx (an unscoped statement is a TenantScopeError, which is a 500);
 *   - no response contains a tenant-B marker or the UUID of tenant B or one of its users;
 *   - every route given B's ids answers 403 or 404 (400 when the id travels in the body);
 *   - a checksum of every tenant-B row is identical before and after each write route.
 * Then: a classic scan, a multi-node scan with an agent and the ping monitor run in A with stub
 * nmap/ping binaries and change only A; a Virtualizor sync against a stub API links only A's IPs;
 * notifications for the same IP fold per tenant; node A's token cannot claim or post B's work;
 * an unscoped statement raises TenantScopeError; the guard log has no TenantScopeError.
 * Phase 3: the host picks the tenant (mapped domain, else the default); a user logging in at
 * another tenant's host gets exactly the wrong-password answer; a session does not carry over to
 * another tenant's host; login issues a new session id; a super-admin logs in at both hosts and
 * /api/tenants/switch changes what every list route returns; API keys are refused at another
 * tenant's host and a super-admin key follows X-Tenant; a suspended tenant's users get 403;
 * domain endpoints are super-admin only. Tenant A's admin in the route table is a plain admin.
 * Phase 4: every platform endpoint (tenants, moves, domains, super-admins, system settings, the
 * platform audit) answers 403 to every tenant role and changes nothing; the platform pages send
 * them home; a super-admin creates, renames, suspends and resumes tenants, maps, moves and
 * unmaps domains, promotes and demotes (never the last), edits system settings apart from tenant
 * settings, and moves a subnet A -> B: conflicts are listed, the dry run changes nothing, the
 * commit matches the preview, and every row either tenant keeps is unchanged.
 * Hardening: X-Forwarded-For counts only from TRUSTED_PROXIES; sign-in failures lock per
 * username+address and per address, never per username alone (a soft, audited signal instead),
 * for passwords, TOTP codes and passkeys; every state-changing route refuses cross-site requests
 * and cookie API writes without X-Requested-With, and the forms refuse posts without the token;
 * /api/auth/me answers API keys; the removed /admin pages redirect and sign nobody in.
 *
 * Every route needs an entry in the case table below, so a new route without an isolation case
 * fails the run. It refuses to touch a database that already has tables.
 *
 *   scripts/check-tenant-isolation.sh            (throwaway MariaDB in Docker, MARIADB_IMAGE)
 *   php tests/tenant-isolation.php               (DB_* must point at a missing or empty database)
 *
 * Exit status 0 when every check passes, 1 otherwise.
 */

$root = dirname(__DIR__);
require $root . '/bootstrap.php';

use App\Support\Audit;
use App\Support\Database;
use App\Support\Notifications;
use App\Support\AppKey;
use App\Support\Totp;
use App\Support\TwoFactor;
use App\Support\Tenant;
use App\Support\TenantGuard;
use App\Support\TenantScopeError;
use App\Support\Uuid;

const MARK_A = 'TENANTA-1c2d';
const MARK_B = 'TENANTB-7f3a';
const PASSWORD = 'isolation-pass-1';
const CIDR = '10.20.30.0/24';
const POOL = 'custom:shared_pool_1';
const ROLES = ['admin', 'operator', 'viewer', 'client'];

if (env('TENANT_GUARD', 'enforce') === 'log') {
    fwrite(STDERR, "TENANT_GUARD=log is set: the suite must run with the guard enforcing\n");
    exit(1);
}

$appKey = base64_encode(random_bytes(32));
$_ENV['APP_KEY'] = $_SERVER['APP_KEY'] = $appKey;
putenv('APP_KEY=' . $appKey);

$failures = [];
$checks = 0;
$fail = static function (string $msg) use (&$failures): void {
    $failures[] = $msg;
    fwrite(STDOUT, "  FAIL {$msg}\n");
};
$ok = static function (bool $cond, string $msg) use (&$checks, $fail): bool {
    $checks++;
    if (!$cond) {
        $fail($msg);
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

$sh = static function (string $command, ?string $stdin = null, array $env = []) use ($root): array {
    $prefix = '';
    foreach ($env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg((string) $v) . ' ';
    }
    $proc = proc_open($prefix . escapeshellarg(PHP_BINARY) . ' ' . $command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root);
    fwrite($pipes[0], (string) $stdin);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    return [proc_close($proc), $out];
};

$guardLog = $root . '/' . TenantGuard::LOG_FILE;
$guardLogStart = is_file($guardLog) ? filesize($guardLog) : 0;

// ---------------------------------------------------------------------------------------------
$step('Install: migrate, first admin (tenant A), bin/tenant.php create (tenant B)');
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0, "migrate.php exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/create-admin.php ' . escapeshellarg(strtolower(MARK_A) . '-admin'), PASSWORD . "\n");
$ok($code === 0, "create-admin exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/tenant.php create tenant-b ' . escapeshellarg('Tenant B ' . MARK_B));
$ok($code === 0, "tenant.php create exited {$code}: " . trim($out)) || exit(1);
[$code, $out] = $sh('bin/tenant.php create tenant-b ' . escapeshellarg('Again'));
$ok($code === 1 && str_contains($out, 'already exists'), 'tenant.php create twice must refuse: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php list --json');
$list = json_decode($out, true);
$ok($code === 0 && is_array($list) && count($list) === 2, 'tenant.php list --json lists 2 tenants: ' . trim($out)) || exit(1);
$tidA = (int) $list[0]['id'];
$tidB = (int) $list[1]['id'];
$slugA = (string) $list[0]['slug'];
$ok((int) $list[0]['is_default'] === 1 && (int) $list[1]['is_default'] === 0 && (int) $list[1]['scan_any_target'] === 0, 'A is the default tenant, B may not scan any target');

// ---------------------------------------------------------------------------------------------
$step('Seed both tenants with overlapping data');

/** Inserts one row with the raw connection and returns its id. */
$ins = static function (string $table, array $row) use ($q, $pdo): int {
    $cols = array_keys($row);
    $q('INSERT INTO `' . $table . '` (`' . implode('`, `', $cols) . '`) VALUES (' . implode(', ', array_fill(0, count($cols), '?')) . ')', array_values($row));
    return (int) $pdo->lastInsertId();
};

$seed = static function (int $tid, string $mark, string $side) use ($ins, $q): array {
    $low = strtolower($mark);
    $hash = password_hash(PASSWORD, PASSWORD_BCRYPT);
    $t = ['tenant' => $tid, 'mark' => $mark];

    $t['group'] = $ins('ip_groups', ['tenant_id' => $tid, 'name' => 'COLO-01', 'description' => "colo {$mark}"]);
    $t['side'] = $side;
    $t['group_only'] = $ins('ip_groups', ['tenant_id' => $tid, 'name' => "only-group-{$t['side']}", 'description' => "only {$mark}"]);
    $t['users'] = [];
    $firstAdmin = (int) $q("SELECT id FROM users WHERE tenant_id = ? AND role = 'admin' ORDER BY id LIMIT 1", [$tid])->fetchColumn();
    foreach (ROLES as $role) {
        if ($role === 'admin' && $firstAdmin > 0) {
            $t['users'][$role] = $firstAdmin;
            continue;
        }
        $name = "{$low}-{$role}";
        $t['users'][$role] = $ins('users', [
            'uuid' => Uuid::v4(), 'tenant_id' => $tid, 'username' => $name, 'password_hash' => $hash, 'role' => $role,
            'email' => "{$role}@{$low}.example.test", 'group_id' => $role === 'client' ? $t['group'] : null,
        ]);
    }
    $t['usernames'] = [];
    foreach ($t['users'] as $role => $id) {
        $t['usernames'][$role] = (string) $q('SELECT username FROM users WHERE id = ?', [$id])->fetchColumn();
    }
    $t['keys'] = [];
    foreach (ROLES as $role) {
        $raw = 'roxy_' . bin2hex(random_bytes(24));
        $t['keys'][$role] = $raw;
        $t['key_ids'][$role] = $ins('api_keys', [
            'tenant_id' => $tid, 'name' => "{$role} key {$mark}", 'key_hash' => hash('sha256', $raw),
            'prefix' => substr($raw, 0, 12) . '...', 'user_id' => $t['users'][$role],
        ]);
    }

    // A user with every sign-in factor: TOTP on, recovery codes and a passkey on the tenant's host.
    $t['mfa_secret'] = Totp::generateSecret();
    $t['mfa_user'] = $ins('users', ['uuid' => Uuid::v4(), 'tenant_id' => $tid, 'username' => "{$low}-mfa", 'password_hash' => $hash, 'role' => 'viewer']);
    $ins('user_totp', ['tenant_id' => $tid, 'user_id' => $t['mfa_user'], 'secret_enc' => AppKey::seal($t['mfa_secret'], 'totp:' . $t['mfa_user']), 'enabled_at' => gmdate('Y-m-d H:i:s')]);
    foreach (range(1, 3) as $n) {
        $ins('user_recovery_codes', ['tenant_id' => $tid, 'user_id' => $t['mfa_user'], 'code_hash' => hash('sha256', "{$low}recovery{$n}")]);
    }
    $t['passkey_cred'] = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $t['passkey'] = $ins('webauthn_credentials', [
        'tenant_id' => $tid, 'user_id' => $t['mfa_user'], 'credential_id' => $t['passkey_cred'], 'user_handle' => 'handle' . $low,
        'rp_id' => "ipam.{$low}.example.test", 'name' => "passkey {$mark}", 'public_key' => "-----BEGIN PUBLIC KEY-----\n{$mark}\n-----END PUBLIC KEY-----",
    ]);
    $t['sso_slug'] = "sso-{$low}";
    $t['sso'] = $ins('oidc_providers', ['tenant_id' => $tid, 'slug' => $t['sso_slug'], 'type' => 'oidc', 'label' => "SSO {$mark}", 'issuer' => "https://id-{$low}.invalid", 'client_id' => "client-{$low}", 'scopes' => 'openid email', 'enabled' => 1]);
    $t['sso_link'] = $ins('user_identities', ['tenant_id' => $tid, 'provider_id' => $t['sso'], 'user_id' => $t['users']['viewer'], 'subject' => "subject-{$mark}", 'subject_hash' => hash('sha256', "subject-{$mark}"), 'email' => "{$low}@example.com", 'name' => "Person {$mark}"]);

    $t['user_session'] = $ins('user_sessions', ['tenant_id' => $tid, 'user_id' => $t['users']['viewer'], 'key_hash' => hash('sha256', random_bytes(16)), 'method' => 'password', 'ip' => '192.0.2.50', 'user_agent' => "agent {$mark}"]);
    $t['subnet'] = $ins('subnets', ['tenant_id' => $tid, 'name' => "LAN {$mark}", 'cidr' => CIDR, 'description' => "shared cidr {$mark}"]);
    $t['pool'] = $ins('subnets', ['tenant_id' => $tid, 'name' => "Pool {$mark}", 'cidr' => POOL, 'description' => "pool {$mark}"]);
    $t['only_cidr'] = $tid === 1 ? '10.98.0.0/24' : '10.99.0.0/24';
    $t['only_subnet'] = $ins('subnets', ['tenant_id' => $tid, 'name' => "Only {$mark}", 'cidr' => $t['only_cidr']]);
    $q('UPDATE subnets SET client_requests = 1 WHERE id = ?', [$t['subnet']]);
    $t['ip_request'] = $ins('ip_requests', ['tenant_id' => $tid, 'user_id' => $t['users']['client'], 'subnet_id' => $t['subnet'], 'hostname' => "wanted-{$low}", 'note' => "request {$mark}"]);
    $t['ips'] = [];
    foreach ([1, 2, 3, 4, 5, 6] as $n) {
        $t['ips'][$n] = $ins('ip_addresses', [
            'tenant_id' => $tid, 'subnet_id' => $t['subnet'], 'ip' => "10.20.30.{$n}", 'hostname' => "host{$n}-{$low}",
            'status' => $n <= 3 ? 'in_use' : 'free', 'os' => 'linux', 'notes' => "note {$mark}", 'open_ports' => '[]',
            'last_seen' => gmdate('Y-m-d H:i:s', time() - 3600),
        ]);
    }
    $t['pool_ip'] = $ins('ip_addresses', ['tenant_id' => $tid, 'subnet_id' => $t['pool'], 'ip' => '198.51.100.7', 'hostname' => "pool-{$low}", 'status' => 'in_use', 'open_ports' => '[]']);
    foreach ($t['ips'] as $n => $ipId) {
        $ins('ip_history', ['tenant_id' => $tid, 'ip_id' => $ipId, 'old_status' => 'free', 'new_status' => 'in_use', 'changed_by' => 'scanner', 'details' => "seen {$mark}"]);
    }
    $t['tag'] = $ins('tags', ['tenant_id' => $tid, 'name' => 'shared-tag', 'color' => '#123456']);
    $t['tag_only'] = $ins('tags', ['tenant_id' => $tid, 'name' => "tag-only-{$t['side']}", 'color' => '#654321']);
    $ins('ip_tags', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'tag_id' => $t['tag']]);
    $ins('ip_group_members', ['tenant_id' => $tid, 'group_id' => $t['group'], 'ip_id' => $t['ips'][1]]);
    $ins('ip_group_members', ['tenant_id' => $tid, 'group_id' => $t['group'], 'ip_id' => $t['ips'][2]]);
    foreach ([1, 2] as $n) {
        $ins('ping_targets', ['tenant_id' => $tid, 'ip_id' => $t['ips'][$n], 'enabled' => 1]);
        $ins('ping_history', ['tenant_id' => $tid, 'ip_id' => $t['ips'][$n], 'latency' => 7, 'reachable' => 1]);
    }
    $t['port'] = $ins('custom_ports', ['tenant_id' => $tid, 'port' => '9999', 'service' => "svc-{$low}", 'product' => "product {$mark}"]);
    $t['node_token'] = 'tok_' . bin2hex(random_bytes(20));
    $t['node'] = $ins('scanner_nodes', [
        'tenant_id' => $tid, 'name' => 'edge-1', 'is_local' => 0, 'token_hash' => hash('sha256', $t['node_token']), 'enabled' => 1,
        'kind' => 'external', 'version' => '1.3.1', 'last_heartbeat_at' => gmdate('Y-m-d H:i:s'), 'public_addresses' => '["203.0.113.' . ($tid === 1 ? 10 : 20) . '"]',
        'deploy_host' => "deploy-{$low}.example.test",
    ]);
    $t['local_node'] = (int) ($q('SELECT id FROM scanner_nodes WHERE tenant_id = ? AND is_local = 1', [$tid])->fetchColumn() ?: 0);
    $t['deploy'] = $ins('scanner_deploys', [
        'tenant_id' => $tid, 'node_id' => $t['node'], 'method' => 'ssh_key', 'host' => "deploy-{$low}.example.test", 'username' => 'root',
        'server_url' => "http://{$low}.example.test", 'status' => 'failed', 'step' => 'done', 'log' => "deploy log {$mark}", 'error' => "err {$mark}",
    ]);
    $ins('scanner_perspectives', ['tenant_id' => $tid, 'node_id' => $t['node'], 'subnet_id' => $t['subnet'], 'perspective' => 'external']);
    $ins('scanner_ip_perspectives', ['tenant_id' => $tid, 'node_id' => $t['node'], 'ip' => '10.20.30.1', 'perspective' => 'external']);

    $t['job'] = $ins('scan_jobs', [
        'tenant_id' => $tid, 'target' => CIDR, 'scan_type' => 'quick', 'status' => 'completed', 'progress' => 100,
        'progress_text' => "done {$mark}", 'started_at' => gmdate('Y-m-d H:i:s', time() - 7200), 'completed_at' => gmdate('Y-m-d H:i:s', time() - 7100),
        'created_by' => $t['users']['admin'], 'result_summary' => json_encode(['hosts' => [['ip' => '10.20.30.1', 'hostname' => "host1-{$low}"]], 'mark' => $mark]),
    ]);
    $t['job2'] = $ins('scan_jobs', [
        'tenant_id' => $tid, 'target' => CIDR, 'scan_type' => 'quick', 'status' => 'completed', 'progress' => 100,
        'started_at' => gmdate('Y-m-d H:i:s', time() - 3600), 'completed_at' => gmdate('Y-m-d H:i:s', time() - 3500),
        'result_summary' => json_encode(['hosts' => [['ip' => '10.20.30.2', 'hostname' => "host2-{$low}"]], 'mark' => $mark]),
    ]);
    $q('UPDATE scan_jobs SET multi_node = 1 WHERE id = ?', [$t['job']]);
    $t['assignment'] = $ins('scan_assignments', [
        'tenant_id' => $tid, 'job_id' => $t['job'], 'node_id' => $t['node'], 'status' => 'done', 'progress' => 100,
        'ips_done' => 6, 'ips_total' => 6, 'nmap_output' => "nmap {$mark}",
    ]);
    $ins('scan_observations', [
        'tenant_id' => $tid, 'job_id' => $t['job'], 'assignment_id' => $t['assignment'], 'node_id' => $t['node'], 'ip' => '10.20.30.1',
        'status' => 'up', 'hostname' => "obs-{$low}", 'ports' => '[{"port":3306,"protocol":"tcp","service":"mysql"}]',
    ]);

    $t['rule'] = $ins('exposure_rules', ['tenant_id' => $tid, 'scope' => 'subnet', 'subnet_id' => $t['subnet'], 'port_from' => 4444, 'port_to' => 4444, 'label' => "rule {$mark}"]);
    $now = gmdate('Y-m-d H:i:s');
    $t['finding'] = $ins('exposure_findings', [
        'tenant_id' => $tid, 'ip' => '10.20.30.1', 'port' => 3306, 'kind' => 'exposed_sensitive', 'subnet_id' => $t['subnet'], 'severity' => 'alert',
        'label' => "MySQL {$mark}", 'service' => 'mysql', 'banner' => "banner {$mark}", 'evidence' => json_encode(['mark' => $mark]),
        'first_seen' => $now, 'last_seen' => $now, 'opened_at' => $now, 'last_job_id' => $t['job'],
    ]);
    $ins('exposure_ports', ['tenant_id' => $tid, 'ip' => '10.20.30.1', 'port' => 3306, 'ext_open' => 1, 'ext_nodes' => json_encode([$t['node']]), 'checked_at' => $now, 'job_id' => $t['job']]);
    $ins('exposure_hosts', ['tenant_id' => $tid, 'ip' => '10.20.30.1', 'covered' => json_encode(['tcp' => true]), 'last_external_at' => $now, 'last_job_id' => $t['job']]);

    $ins('ip_services', [
        'tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'proto' => 'tcp', 'port' => 3306, 'service' => 'mysql', 'product' => "MySQL {$mark}", 'version' => '8.0', 'probed' => 1, 'tls' => 1,
        'title' => "title {$mark}", 'cert_subject' => "commonName=db.{$low}.example.test", 'cert_issuer' => "commonName=CA {$mark}", 'cert_not_after' => gmdate('Y-m-d H:i:s', time() + 90 * 86400),
        'nodes' => json_encode([$t['node']]), 'first_seen' => $now, 'last_seen' => $now,
    ]);
    $ins('ip_service_hosts', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'covered' => json_encode([$t['node'] => ['base']]), 'first_at' => $now, 'last_at' => $now]);

    $t['virt'] = $ins('virtualizor_servers', ['tenant_id' => $tid, 'source' => 'ui', 'name' => "virt-{$low}", 'host' => "virt-{$side}.invalid", 'last_sync_status' => 'ok']);
    $t['vps'] = $ins('virtualizor_vps', ['tenant_id' => $tid, 'server_id' => $t['virt'], 'vpsid' => '101', 'vps_name' => 'v101', 'hostname' => "vps-{$low}", 'state' => 'running', 'ipv4' => '["10.20.30.4"]']);
    $t['pve'] = $ins('virtualizor_servers', [
        'tenant_id' => $tid, 'source' => 'ui', 'provider' => 'proxmox', 'name' => "pve-{$low}", 'host' => "pve-{$side}.invalid",
        'token_name' => 'roxipam@pve!sync', 'verify_tls' => 0, 'last_sync_status' => 'ok',
    ]);
    $t['guest'] = $ins('virtualizor_vps', [
        'tenant_id' => $tid, 'server_id' => $t['pve'], 'vpsid' => '300', 'vps_name' => "guest-{$low}", 'hostname' => "guest-{$low}", 'state' => 'running',
        'virt' => 'qemu', 'node' => 'pve1', 'ip_source' => 'agent', 'ipv4' => '["10.20.30.6"]',
    ]);
    $q("UPDATE ip_addresses SET vmid = '300', vname = ?, vserver = ?, virt_server_id = ?, virt_orphaned_at = UTC_TIMESTAMP() WHERE id = ?", ["guest-{$low}", "pve-{$low}", $t['pve'], $t['ips'][6]]);

    $t['domain_name'] = "{$t['side']}-only.example.test";
    $t['domain'] = $ins('domains', ['tenant_id' => $tid, 'domain' => $t['domain_name'], 'is_primary' => 0]);
    $ins('roles', ['tenant_id' => $tid, 'name' => 'auditor', 'label' => "Auditor {$mark}"]);
    $ins('role_permissions', ['tenant_id' => $tid, 'role' => 'auditor', 'resource' => 'ips', 'action' => 'read', 'allowed' => 1]);
    foreach (['ripe_atlas_api_key' => "ripe-{$low}-secret-9876", 'ping_monitor_enabled' => 'true', 'branding_footer_text' => "Footer {$mark}", 'virtualizor_sync_interval' => '0',
        'tenant_smtp_host' => "smtp-{$low}.example.test", 'tenant_smtp_username' => "relay-{$low}", 'tenant_smtp_from_name' => "NOC {$mark}"] as $k => $v) {
        $q('INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)', [$tid, $k, $v]);
    }

    Tenant::run($tid, static function () use ($mark, &$t): void {
        Audit::log($t['users']['admin'], $t['usernames']['admin'], 'ip.update', "audit {$mark}", ['mark' => $mark]);
        Audit::notify('ping_failed', "10.20.30.1 unreachable {$mark}", "host1 {$mark}", 'danger', "/ip/detail?id={$t['ips'][1]}", 'ping:10.20.30.1', '10.20.30.1', 'down');
        Audit::notify('scan_complete', "Scan done {$mark}", "scan {$mark}", 'info', '/scan');
    });
    $t['notification'] = (int) $q('SELECT id FROM notifications WHERE tenant_id = ? ORDER BY id LIMIT 1', [$tid])->fetchColumn();
    $t['occurrence'] = (int) $q('SELECT occurrence_id FROM notification_groups WHERE tenant_id = ? ORDER BY occurrence_id LIMIT 1', [$tid])->fetchColumn();
    return $t;
};

$A = $seed($tidA, MARK_A, 'a');
$B = $seed($tidB, MARK_B, 'b');
$rootName = 'platform-root';
[$code, $out] = $sh('bin/tenant.php super-admin remove ' . escapeshellarg($A['usernames']['admin']));
$ok($code === 1 && str_contains($out, 'last super-admin'), 'super-admin remove refuses the last super-admin: ' . trim($out));
$rootId = $ins('users', ['uuid' => Uuid::v4(), 'tenant_id' => $tidA, 'username' => $rootName, 'password_hash' => password_hash(PASSWORD, PASSWORD_BCRYPT), 'role' => 'viewer']);
$rootKey = 'roxy_' . bin2hex(random_bytes(24));
$ins('api_keys', ['tenant_id' => $tidA, 'name' => 'root key', 'key_hash' => hash('sha256', $rootKey), 'prefix' => substr($rootKey, 0, 12) . '...', 'user_id' => $rootId]);
[$code, $out] = $sh('bin/tenant.php super-admin add ' . escapeshellarg($rootName) . ' --dry-run');
$ok($code === 0 && (int) $q('SELECT is_super_admin FROM users WHERE id = ?', [$rootId])->fetchColumn() === 0, 'super-admin add --dry-run changes nothing: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php super-admin add ' . escapeshellarg($rootName));
$ok($code === 0, 'super-admin add: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php super-admin add ' . escapeshellarg($rootName));
$ok($code === 0 && str_contains($out, 'no changes'), 'super-admin add again is a no-op: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php super-admin remove ' . escapeshellarg($A['usernames']['admin']));
$ok($code === 0, 'super-admin remove demotes the first admin: ' . trim($out));
$supers = $q('SELECT username FROM users WHERE is_super_admin = 1')->fetchAll(PDO::FETCH_COLUMN);
$ok($supers === [$rootName], 'the only super-admin is ' . $rootName . ' (got ' . implode(',', $supers) . ')');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action IN ('super_admin.add', 'super_admin.remove')")->fetchColumn() === 2, 'promotion and demotion are platform audit events');
$q('DELETE FROM auth_throttle');
$ok($A['notification'] > 0 && $B['notification'] > 0 && $A['occurrence'] > 0 && $B['occurrence'] > 0, 'notifications seeded in both tenants');
$groupsForKey = (int) $q("SELECT COUNT(DISTINCT tenant_id) FROM notification_groups WHERE group_key = 'ping:10.20.30.1'")->fetchColumn();
$ok($groupsForKey === 2, "the same group key in two tenants makes two notification groups (got {$groupsForKey})");

// ---------------------------------------------------------------------------------------------
/** Checksum of every tenant-B row: tenant tables, its domains and its tenants row. */
$tenantTables = [...TenantGuard::TABLES, 'domains'];
$columns = [];
foreach ($q('SELECT TABLE_NAME AS t, COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME, ORDINAL_POSITION', [$dbName])->fetchAll() as $r) {
    $columns[$r['t']][] = $r['c'];
}
$checksum = static function (int $tid) use ($q, $tenantTables, $columns): array {
    $out = [];
    foreach ($tenantTables as $table) {
        $expr = 'CONCAT_WS(\'|\', ' . implode(', ', array_map(static fn ($c) => "COALESCE(`{$c}`, '\\\\N')", $columns[$table])) . ')';
        $row = $q("SELECT COUNT(*) AS n, COALESCE(SUM(CRC32({$expr})), 0) AS s, COALESCE(BIT_XOR(CRC32(MD5({$expr}))), 0) AS x FROM `{$table}` WHERE tenant_id = ?", [$tid])->fetch();
        $out[$table] = "{$row['n']}:{$row['s']}:{$row['x']}";
    }
    $out['tenants'] = (string) $q('SELECT CONCAT_WS(\'|\', id, uuid, slug, name, is_default, status, scan_any_target) FROM tenants WHERE id = ?', [$tid])->fetchColumn();
    return $out;
};
$diff = static function (array $before, array $after): string {
    $changed = [];
    foreach ($before as $t => $v) {
        if (($after[$t] ?? null) !== $v) {
            $changed[] = $t;
        }
    }
    return implode(', ', $changed);
};

// ---------------------------------------------------------------------------------------------
$step('Start the app (php -S, guard enforcing)');
$stubs = $root . '/tests/stubs';
$probe = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) env('ISOLATION_PORT', 0) ?: (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$base = "http://127.0.0.1:{$port}";
$serverEnv = [
    'PHP_CLI_SERVER_WORKERS' => '4',
    'NMAP_PATH' => $stubs . '/nmap',
    'PING_PATH' => $stubs . '/ping',
    'APP_URL' => $base,
    'TENANT_GUARD' => 'enforce',
    'DEPLOY_SECRET_KEY' => base64_encode(random_bytes(32)),
    'APP_KEY' => $appKey,
    'TRUSTED_PROXIES' => '127.0.0.3',
    'HYPERVISOR_ALLOW_LOOPBACK' => 'true',
];
$envPrefix = '';
foreach ($serverEnv as $k => $v) {
    $envPrefix .= $k . '=' . escapeshellarg($v) . ' ';
}
$serverLog = sys_get_temp_dir() . '/roxipam-isolation-server-' . getmypid() . '.log';
$server = proc_open(
    'exec env ' . $envPrefix . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $serverLog, 'a'], 2 => ['file', $serverLog, 'a']],
    $serverPipes,
    $root
);
register_shutdown_function(static function () use ($server): void {
    if (is_resource($server)) {
        proc_terminate($server);
    }
});
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100_000);
}
$ok(@fsockopen('127.0.0.1', $port) !== false, "the app answers on {$port}: " . substr((string) @file_get_contents($serverLog), 0, 800)) || exit(1);

/**
 * One HTTP request. $who: null (anonymous), ['session' => cookie] or ['key' => raw key], plus
 * optionally 'host', 'from' (a 127.0.0.0/8 source address, so the app sees another REMOTE_ADDR),
 * 'headers' (extra header lines), 'xhr' => false (a session request without X-Requested-With)
 * and 'base' (another server). A body is sent as JSON, or form-encoded when it is ['__form' => [...]].
 *
 * @return array{status: int, body: string, headers: array<string>}
 */
$http = static function (string $method, string $path, ?array $body = null, ?array $who = null, int $timeout = 20) use ($base): array {
    $headers = ['Accept: application/json'];
    $content = null;
    if ($body !== null) {
        if (isset($body['__form'])) {
            $headers[] = 'Content-Type: application/x-www-form-urlencoded';
            $content = http_build_query($body['__form']);
        } else {
            $headers[] = 'Content-Type: application/json';
            $content = json_encode($body);
        }
    }
    if (isset($who['host'])) {
        $headers[] = 'Host: ' . $who['host'];
    }
    if (isset($who['session'])) {
        $headers[] = 'Cookie: ' . $who['session'];
        if (($who['xhr'] ?? true) !== false) {
            $headers[] = 'X-Requested-With: XMLHttpRequest';
        }
    }
    foreach ($who['headers'] ?? [] as $line) {
        $headers[] = $line;
    }
    if (isset($who['key'])) {
        $headers[] = 'X-Api-Key: ' . $who['key'];
    }
    if (isset($who['agent'])) {
        $headers[] = 'Authorization: Bearer ' . $who['agent'];
    }
    $ctx = stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $headers), 'content' => $content,
        'ignore_errors' => true, 'timeout' => $timeout, 'follow_location' => 0,
    ]] + (isset($who['from']) ? ['socket' => ['bindto' => $who['from'] . ':0']] : []));
    $resp = @file_get_contents(($who['base'] ?? $base) . $path, false, $ctx);
    $h = $http_response_header ?? [];
    $status = 0;
    foreach ($h as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
            $status = (int) $m[1];
        }
    }
    return ['status' => $status, 'body' => (string) $resp, 'headers' => $h];
};

$login = static function (string $username, ?string $host = null) use ($http): ?string {
    $r = $http('POST', '/api/auth/login', ['username' => $username, 'password' => PASSWORD], $host !== null ? ['host' => $host] : null);
    foreach ($r['headers'] as $line) {
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            return $r['status'] === 200 ? $m[1] : null;
        }
    }
    return null;
};

$identities = [];
foreach (ROLES as $role) {
    $cookie = $login($A['usernames'][$role]);
    $ok($cookie !== null, "tenant-A {$role} can log in");
    $identities["{$role}/session"] = ['session' => (string) $cookie];
    $identities["{$role}/key"] = ['key' => $A['keys'][$role]];
}
$bHost = $B['domain_name'];
$bAdmin = ['session' => (string) $login($B['usernames']['admin'], $bHost), 'host' => $bHost];
$ok($bAdmin['session'] !== '', 'tenant-B admin logs in at its own host ' . $bHost);

$uuidsB = [(string) $q('SELECT uuid FROM tenants WHERE id = ?', [$tidB])->fetchColumn(), ...$q('SELECT uuid FROM users WHERE tenant_id = ?', [$tidB])->fetchAll(PDO::FETCH_COLUMN)];
$leak = static function (string $body) use ($uuidsB): ?string {
    foreach ([...$uuidsB, MARK_B, strtolower(MARK_B), 'ripe-' . strtolower(MARK_B)] as $needle) {
        if (stripos($body, $needle) !== false) {
            return $needle;
        }
    }
    return null;
};

// ---------------------------------------------------------------------------------------------
$step('Positive controls: each tenant sees its own rows, never the other\'s');
$positive = ['/api/subnets', '/api/ip-requests', '/api/ips/all?limit=200', '/api/groups', '/api/tags', '/api/users', '/api/scanners', '/api/exposure/findings',
    '/api/exposure/policy', '/api/audit', '/api/history/recent', '/api/notifications', '/api/ping/targets', '/api/ports',
    '/api/virtualizor/servers', '/api/search?q=host1', '/api/acl', '/api/apikeys', '/api/domains', '/api/history/export/all?format=csv',
    '/api/dashboard', '/api/scans', '/api/virtualizor/vps', '/api/exposure/coverage', '/api/proxmox/servers', '/api/proxmox/guests',
    '/api/inventory/services', '/api/inventory/services/export?format=csv', '/api/inventory/software', '/api/inventory/certificates', '/api/inventory/certificates/export?format=json', '/api/inventory/filters'];
$needles = ['/api/tags' => ['tag-only-a', 'tag-only-b'], '/api/domains' => [$A['domain_name'], $B['domain_name']]];
foreach ($positive as $path) {
    [$needleA, $needleB] = $needles[$path] ?? [MARK_A, MARK_B];
    $r = $http('GET', $path, null, $identities['admin/session']);
    $ok($r['status'] === 200, "A admin GET {$path} answers 200 (got {$r['status']})");
    $ok(stripos($r['body'], $needleA) !== false, "A admin GET {$path} shows A's rows");
    $ok($leak($r['body']) === null && stripos($r['body'], $needleB) === false, "A admin GET {$path} shows no tenant-B row");
    $r = $http('GET', $path, null, $bAdmin);
    $ok($r['status'] === 200 && stripos($r['body'], $needleB) !== false, "B admin GET {$path} shows B's rows (got {$r['status']})");
    $ok(stripos($r['body'], MARK_A) === false && stripos($r['body'], $needleA) === false, "B admin GET {$path} shows no tenant-A row");
}
$r = $http('GET', '/api/settings', null, $identities['admin/session']);
$s = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && !str_contains($r['body'], 'ripe-' . strtolower(MARK_A) . '-secret'), 'GET /api/settings never returns the raw RIPE Atlas key');
$ok(str_ends_with((string) ($s['ripe_atlas_api_key'] ?? ''), '9876'), 'GET /api/settings shows the RIPE key masked to its last 4 characters');
$ok(!array_filter(array_keys($s), static fn ($k) => str_starts_with((string) $k, 'branding_')), 'GET /api/settings returns no branding keys');
$r = $http('PUT', '/api/settings', ['ripe_atlas_api_key' => $s['ripe_atlas_api_key'] ?? '', 'alert_subnet_threshold' => '81'], $identities['admin/session']);
$ok($r['status'] === 200 && $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ripe_atlas_api_key'", [$tidA])->fetchColumn() === 'ripe-' . strtolower(MARK_A) . '-secret-9876', 'saving the masked RIPE key back keeps the real key');
$pingInterval = static fn (int $t) => $q("SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ping_monitor_interval'", [$t])->fetchColumn();
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 45], $identities['admin/session']);
$ok($r['status'] === 200 && (json_decode($r['body'], true)['ping_monitor_interval'] ?? null) === '45' && $pingInterval($tidA) === '45' && $pingInterval($tidB) === false,
    "A's admin sets A's ping interval to 45 s; B has no interval row ({$r['status']})");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'settings.update' AND details LIKE ?", [$tidA, '%ping_monitor_interval%45%'])->fetchColumn() === 1, 'the change is audited in A');
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => '120'], $bAdmin);
$ok($r['status'] === 200 && $pingInterval($tidB) === '120' && $pingInterval($tidA) === '45', "B's admin sets B's to 120 s; A's stays 45 ({$r['status']})");
foreach (['operator', 'viewer', 'client'] as $role) {
    foreach (['session', 'key'] as $via) {
        $r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 10], $identities["{$role}/{$via}"]);
        $ok($r['status'] === 403, "A's {$role} ({$via}) cannot set the ping interval ({$r['status']})");
    }
}
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 11], $identities['admin/session'] + ['headers' => ['X-Tenant: tenant-b']]);
$ok($r['status'] < 500 && $pingInterval($tidB) === '120', "A's admin naming tenant B with X-Tenant does not reach B ({$r['status']})");
$r = $http('PUT', '/api/settings', ['ping_monitor_interval' => 12], ['key' => $A['keys']['admin'], 'host' => $bHost]);
$ok($r['status'] < 500 && $pingInterval($tidB) === '120', "A's admin key at B's host does not reach B ({$r['status']})");
$http('PUT', '/api/settings', ['ping_monitor_interval' => 45], $identities['admin/session']);
foreach ([0, -1, 9, 3601, 1000000000, '1e9', '30.5', 30.5, '', ' ', 'abc', "30' OR '1'='1", '0x1e', true, false, null, [], [30], ['seconds' => 30]] as $bad) {
    $r = $http('PUT', '/api/settings', ['ping_monitor_interval' => $bad], $identities['admin/session']);
    $ok($r['status'] === 400 && $pingInterval($tidA) === '45', 'a hostile ping interval is 400 and changes nothing: ' . json_encode($bad) . " ({$r['status']})");
}
foreach ([10, '3600', ' 60 '] as $edge) {
    $r = $http('PUT', '/api/settings', ['ping_monitor_interval' => $edge], $bAdmin);
    $ok($r['status'] === 200 && $pingInterval($tidB) === (string) (int) trim((string) $edge), 'a bound is accepted and stored as whole seconds: ' . json_encode($edge));
}
$http('PUT', '/api/settings', ['ping_monitor_interval' => '120'], $bAdmin);
$r = $http('POST', '/api/acl/save', ['role' => 'client', 'permissions' => ['exposure' => ['read' => true]]], $identities['admin/session']);
$ok($r['status'] === 400, "the ACL refuses to grant the client role exposure (got {$r['status']})");
$r = $http('POST', '/api/groups', ['name' => 'only-group-b'], $identities['admin/session']);
$ok($r['status'] >= 200 && $r['status'] < 300, "A can create a group with a name tenant B uses (got {$r['status']}: " . substr($r['body'], 0, 120) . ')');
$r = $http('POST', '/api/tags', ['name' => 'tag-only-b'], $identities['admin/session']);
$ok($r['status'] >= 200 && $r['status'] < 300, "A can create a tag with a name tenant B uses (got {$r['status']})");
$r = $http('POST', '/api/subnets', ['name' => 'overlap', 'cidr' => $B['only_cidr']], $identities['admin/session']);
$ok($r['status'] >= 200 && $r['status'] < 300, "A can create a subnet with a CIDR only tenant B has (got {$r['status']}: " . substr($r['body'], 0, 120) . ')');
$r = $http('POST', '/api/subnets', ['name' => 'dup', 'cidr' => CIDR], $identities['admin/session']);
$ok($r['status'] === 400 || $r['status'] === 409, "A cannot create a CIDR it already has (got {$r['status']})");
$r = $http('POST', "/api/groups/{$A['group']}/members", ['ip_ids' => [$B['ips'][3]]], $identities['admin/session']);
$ok(in_array($r['status'], [400, 403, 404, 422], true), "adding B's IP to an A group fails (got {$r['status']})");
$r = $http('GET', '/api/dashboard/client', null, $identities['client/session']);
$ok($r['status'] === 200 && str_contains($r['body'], 'host1-' . strtolower(MARK_A)) && !str_contains($r['body'], 'host3-' . strtolower(MARK_A)), 'the A client dashboard shows only its group\'s IPs');

// ---------------------------------------------------------------------------------------------
$step('Every route, every tenant-A role, session and API key, with tenant B\'s ids');

$deny = [403, 404];
$denyBody = [400, 403, 404, 409, 422];
/*
 * Case table: "METHOD /route" => list of [method, path, body, expect]. expect: 'deny' (403/404),
 * 'denyBody' (400/403/404/422: a B id travels in the body), 'any' (whatever status, but no 5xx,
 * no B marker, B unchanged). 'agent' and 'anon' mark routes driven elsewhere or anonymously.
 */
$b = $B;
$a = $A;
$cases = [
    'POST /api/auth/login' => [['POST', '/api/auth/login', ['username' => $b['usernames']['viewer'], 'password' => 'wrong-password'], 'any']],
    'POST /api/auth/logout' => 'anon',
    'PUT /api/auth/password' => [['PUT', '/api/auth/password', ['currentPassword' => 'not-the-password', 'newPassword' => 'whatever-123'], 'any']],
    'PUT /api/auth/reset-password/(\d+)' => [['PUT', "/api/auth/reset-password/{$b['users']['viewer']}", ['newPassword' => 'changed-12345'], 'deny']],
    'GET /api/auth/me' => [['GET', '/api/auth/me', null, 'any']],
    'POST /api/auth/2fa' => [['POST', '/api/auth/2fa', ['code' => '123456'], 'any'], ['POST', '/api/auth/2fa', ['recovery_code' => 'tenantbrecovery1'], 'any']],
    'GET /api/auth/2fa' => [['GET', '/api/auth/2fa', null, 'any']],
    'POST /api/auth/totp/setup' => [['POST', '/api/auth/totp/setup', null, 'any']],
    'POST /api/auth/totp/enable' => [['POST', '/api/auth/totp/enable', ['code' => '123456'], 'any']],
    'POST /api/auth/totp/disable' => [['POST', '/api/auth/totp/disable', ['password' => 'not-the-password'], 'any']],
    'POST /api/auth/recovery-codes' => [['POST', '/api/auth/recovery-codes', ['password' => 'not-the-password'], 'any']],
    'POST /api/auth/passkey/options' => [['POST', '/api/auth/passkey/options', null, 'any']],
    'POST /api/auth/passkey/login' => [['POST', '/api/auth/passkey/login', ['id' => $b['passkey_cred'], 'clientDataJSON' => 'e30', 'authenticatorData' => 'AA', 'signature' => 'AA'], 'any']],
    'GET /api/auth/passkeys' => [['GET', '/api/auth/passkeys', null, 'any']],
    'POST /api/auth/passkeys/options' => [['POST', '/api/auth/passkeys/options', null, 'any']],
    'POST /api/auth/passkeys' => [['POST', '/api/auth/passkeys', ['name' => 'hijack', 'clientDataJSON' => 'e30', 'attestationObject' => 'AA'], 'any']],
    'PUT /api/auth/passkeys/(\d+)' => [['PUT', "/api/auth/passkeys/{$b['passkey']}", ['name' => 'hijack'], 'deny']],
    'DELETE /api/auth/passkeys/(\d+)' => [['DELETE', "/api/auth/passkeys/{$b['passkey']}", null, 'deny']],
    'POST /api/auth/2fa/resend' => [['POST', '/api/auth/2fa/resend', null, 'any']],
    'PUT /api/auth/email' => [['PUT', '/api/auth/email', ['email' => 'hijack@example.com', 'password' => 'not-the-password'], 'any']],
    'POST /api/auth/email/verify' => [['POST', '/api/auth/email/verify', null, 'any']],
    'POST /api/auth/email-2fa/enable' => [['POST', '/api/auth/email-2fa/enable', ['password' => 'not-the-password'], 'any']],
    'POST /api/auth/email-2fa/disable' => [['POST', '/api/auth/email-2fa/disable', ['password' => 'not-the-password'], 'any']],
    'GET /api/auth/sessions' => [['GET', '/api/auth/sessions', null, 'any']],
    'DELETE /api/auth/sessions' => [['DELETE', '/api/auth/sessions', null, 'any']],
    'DELETE /api/auth/sessions/(\d+)' => [['DELETE', "/api/auth/sessions/{$b['user_session']}", null, 'deny']],
    'GET /api/users/(\d+)/sessions' => [['GET', "/api/users/{$b['users']['viewer']}/sessions", null, 'deny']],
    'DELETE /api/users/(\d+)/sessions' => [['DELETE', "/api/users/{$b['users']['viewer']}/sessions", null, 'deny']],
    'DELETE /api/users/(\d+)/sessions/(\d+)' => [
        ['DELETE', "/api/users/{$b['users']['viewer']}/sessions/{$b['user_session']}", null, 'deny'],
        ['DELETE', "/api/users/{$a['users']['viewer']}/sessions/{$b['user_session']}", null, 'deny'],
    ],
    'POST /api/users/(\d+)/reset-2fa' => [['POST', "/api/users/{$b['mfa_user']}/reset-2fa", null, 'deny']],
    'GET /api/tenants' => [['GET', '/api/tenants', null, 'deny']],
    'POST /api/tenants/switch' => [['POST', '/api/tenants/switch', ['tenant_id' => $b['tenant']], 'deny']],
    'POST /api/tenants' => [['POST', '/api/tenants', ['name' => 'Hijack', 'slug' => 'hijack'], 'deny']],
    'POST /api/tenants/move' => [
        ['POST', '/api/tenants/move', ['from' => $b['tenant'], 'to' => $a['tenant'], 'subnets' => [$b['only_subnet']], 'dry_run' => false], 'deny'],
        ['POST', '/api/tenants/move', ['from' => $b['tenant'], 'to' => $a['tenant'], 'subnets' => [$b['only_subnet']], 'dry_run' => true], 'deny'],
    ],
    'PUT /api/tenants/(\d+)' => [['PUT', "/api/tenants/{$b['tenant']}", ['name' => 'Hijack', 'scan_any_target' => true], 'deny'], ['PUT', "/api/tenants/{$a['tenant']}", ['scan_any_target' => false], 'deny']],
    'POST /api/tenants/(\d+)/suspend' => [['POST', "/api/tenants/{$b['tenant']}/suspend", null, 'deny']],
    'POST /api/tenants/(\d+)/resume' => [['POST', "/api/tenants/{$b['tenant']}/resume", null, 'deny']],
    'GET /api/tenants/(\d+)/movable' => [['GET', "/api/tenants/{$b['tenant']}/movable", null, 'deny'], ['GET', "/api/tenants/{$a['tenant']}/movable", null, 'deny']],
    'GET /api/platform/audit' => [['GET', '/api/platform/audit', null, 'deny']],
    'GET /api/platform/domains' => [['GET', '/api/platform/domains', null, 'deny']],
    'GET /api/platform/users' => [['GET', '/api/platform/users', null, 'deny'], ['GET', '/api/platform/users?q=' . urlencode(strtolower(MARK_B)), null, 'deny']],
    'PUT /api/platform/users/(\d+)/super-admin' => [
        ['PUT', "/api/platform/users/{$a['users']['viewer']}/super-admin", ['is_super_admin' => true], 'deny'],
        ['PUT', "/api/platform/users/{$b['users']['admin']}/super-admin", ['is_super_admin' => true], 'deny'],
    ],
    'GET /api/system/settings' => [['GET', '/api/system/settings', null, 'deny']],
    'PUT /api/system/settings' => [['PUT', '/api/system/settings', ['max_concurrent_scans' => 1], 'deny']],
    'GET /api/system/mail' => [['GET', '/api/system/mail', null, 'deny']],
    'PUT /api/system/mail' => [['PUT', '/api/system/mail', ['host' => 'smtp.example.com', 'from_address' => 'ipam@example.com'], 'deny']],
    'POST /api/system/mail/test' => [['POST', '/api/system/mail/test', ['to' => 'rcpt@example.com'], 'deny']],
    'GET /mail/preview' => [['GET', '/mail/preview', null, 'any']],
    'GET /mail/preview/([a-z0-9-]+)' => [['GET', '/mail/preview/two-factor-code', null, 'any'], ['GET', '/mail/preview/verify-email?domain=' . urlencode($b['domain_name']), null, 'any']],

    'GET /api/branding' => [['GET', '/api/branding', null, 'any']],
    'GET /api/branding/admin' => [['GET', '/api/branding/admin', null, 'any']],
    'POST /api/branding/save' => [['POST', '/api/branding/save', ['__form' => ['domain' => $b['domain_name'], 'site_name' => 'Hijack']], 'denyBody']],
    'POST /api/branding/reset' => [['POST', '/api/branding/reset', ['domain' => $b['domain_name']], 'denyBody']],
    'POST /api/branding/reset-color' => [['POST', '/api/branding/reset-color', ['domain' => $b['domain_name'], 'key' => 'primary_color'], 'denyBody']],
    'GET /api/domains' => [['GET', '/api/domains', null, 'any']],
    'POST /api/domains' => [['POST', '/api/domains', ['domain' => $b['domain_name'], 'provision' => false], 'denyBody']],
    'PUT /api/domains/(\d+)' => [['PUT', "/api/domains/{$b['domain']}", ['tenant_id' => $a['tenant']], 'deny'], ['PUT', "/api/domains/{$a['domain']}", ['tenant_id' => $b['tenant']], 'deny']],
    'DELETE /api/domains/(\d+)' => [['DELETE', "/api/domains/{$b['domain']}", null, 'deny']],
    'POST /api/domains/(\d+)/primary' => [['POST', "/api/domains/{$b['domain']}/primary", null, 'deny']],
    'POST /api/domains/(\d+)/provision' => [['POST', "/api/domains/{$b['domain']}/provision", null, 'deny']],
    'POST /api/domains/(\d+)/renew-cert' => [['POST', "/api/domains/{$b['domain']}/renew-cert", null, 'deny']],
    'GET /api/nginx-config' => [['GET', '/api/nginx-config', null, 'any']],

    'GET /api/subnets/(\d+)/ips' => [['GET', "/api/subnets/{$b['subnet']}/ips", null, 'deny']],
    'POST /api/ips/import' => [['POST', '/api/ips/import', ['subnet_id' => $b['subnet'], 'ips' => ['10.20.30.50']], 'denyBody']],
    'PUT /api/ips/bulk' => [['PUT', '/api/ips/bulk', ['ids' => array_values($b['ips']), 'status' => 'reserved', 'notes' => 'hijack'], 'any']],
    'GET /api/ips/all' => [['GET', '/api/ips/all?search=10.20.30', null, 'any']],
    'GET /api/ips/(\d+)' => [['GET', "/api/ips/{$b['ips'][1]}", null, 'deny']],
    'PUT /api/ips/(\d+)' => [['PUT', "/api/ips/{$b['ips'][1]}", ['hostname' => 'hijack', 'status' => 'reserved'], 'deny']],
    'POST /api/ips' => [['POST', '/api/ips', ['subnet_id' => $b['subnet'], 'ip' => '10.20.30.77'], 'denyBody']],
    'DELETE /api/ips/(\d+)' => [['DELETE', "/api/ips/{$b['ips'][6]}", null, 'deny']],

    'GET /api/subnets' => [['GET', '/api/subnets', null, 'any']],
    'POST /api/subnets' => [['POST', '/api/subnets', ['name' => 'again', 'cidr' => CIDR], 'any']],
    'GET /api/subnets/(\d+)' => [['GET', "/api/subnets/{$b['subnet']}", null, 'deny']],
    'PUT /api/subnets/(\d+)' => [['PUT', "/api/subnets/{$b['subnet']}", ['name' => 'hijack'], 'deny']],
    'DELETE /api/subnets/(\d+)' => [['DELETE', "/api/subnets/{$b['only_subnet']}", null, 'deny']],

    'POST /api/scans' => [['POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$b['node']]], 'denyBody']],
    'GET /api/scans' => [['GET', '/api/scans', null, 'any']],
    'GET /api/scans/(\d+)/stream' => [['GET', "/api/scans/{$b['job']}/stream", null, 'deny']],
    'GET /api/scans/(\d+)' => [['GET', "/api/scans/{$b['job']}", null, 'deny']],
    'GET /api/scans/(\d+)/comparison' => [['GET', "/api/scans/{$b['job']}/comparison", null, 'deny']],

    'GET /api/exposure/findings' => [
        ['GET', '/api/exposure/findings', null, 'any'],
        ['GET', "/api/exposure/findings?subnet_id={$b['subnet']}", null, 'any'],
        ['GET', '/api/exposure/findings?ip=10.20.30.1', null, 'any'],
    ],
    'GET /api/exposure/findings/(\d+)' => [['GET', "/api/exposure/findings/{$b['finding']}", null, 'deny']],
    'POST /api/exposure/findings/bulk' => [['POST', '/api/exposure/findings/bulk', ['action' => 'acknowledge', 'ids' => [$b['finding']]], 'any']],
    'POST /api/exposure/findings/(\d+)/acknowledge' => [['POST', "/api/exposure/findings/{$b['finding']}/acknowledge", ['note' => 'x'], 'deny']],
    'POST /api/exposure/findings/(\d+)/accept' => [['POST', "/api/exposure/findings/{$b['finding']}/accept", ['reason' => 'x'], 'deny']],
    'POST /api/exposure/findings/(\d+)/reopen' => [['POST', "/api/exposure/findings/{$b['finding']}/reopen", null, 'deny']],
    'GET /api/exposure/policy' => [['GET', '/api/exposure/policy', null, 'any']],
    'POST /api/exposure/policy' => [['POST', '/api/exposure/policy', ['scope' => 'subnet', 'subnet_id' => $b['subnet'], 'ports' => '5555', 'action' => 'sensitive', 'severity' => 'alert', 'label' => 'x'], 'denyBody']],
    'PUT /api/exposure/policy/(\d+)' => [['PUT', "/api/exposure/policy/{$b['rule']}", ['scope' => 'global', 'ports' => '4444', 'action' => 'sensitive', 'severity' => 'alert', 'label' => 'hijack'], 'deny']],
    'DELETE /api/exposure/policy/(\d+)' => [['DELETE', "/api/exposure/policy/{$b['rule']}", null, 'deny']],
    'GET /api/exposure/coverage' => [['GET', '/api/exposure/coverage', null, 'any']],
    'GET /api/subnets/(\d+)/scanning' => [['GET', "/api/subnets/{$b['subnet']}/scanning", null, 'deny']],
    'PUT /api/subnets/(\d+)/auto-scan' => [
        ['PUT', "/api/subnets/{$b['subnet']}/auto-scan", ['nodes' => [], 'include_external' => false], 'deny'],
        ['PUT', "/api/subnets/{$a['subnet']}/auto-scan", ['nodes' => [$b['node']], 'include_external' => false], 'denyBody'],
    ],
    'PUT /api/subnets/(\d+)/schedule' => [['PUT', "/api/subnets/{$b['subnet']}/schedule", ['mode' => 'off'], 'deny']],
    'GET /api/ip-requests' => [['GET', '/api/ip-requests', null, 'any']],
    'POST /api/ip-requests' => [['POST', '/api/ip-requests', ['subnet_id' => $b['only_subnet'], 'note' => 'hijack'], 'denyBody']],
    'POST /api/ip-requests/(\d+)/cancel' => [['POST', "/api/ip-requests/{$b['ip_request']}/cancel", null, 'deny']],
    'POST /api/ip-requests/(\d+)/approve' => [['POST', "/api/ip-requests/{$b['ip_request']}/approve", [], 'deny']],
    'POST /api/ip-requests/(\d+)/reject' => [['POST', "/api/ip-requests/{$b['ip_request']}/reject", ['reason' => 'hijack'], 'deny']],
    'PUT /api/subnets/(\d+)/perspective' => [
        ['PUT', "/api/subnets/{$b['subnet']}/perspective", ['node_id' => $a['node'], 'perspective' => 'internal'], 'deny'],
        ['PUT', "/api/subnets/{$a['subnet']}/perspective", ['node_id' => $b['node'], 'perspective' => 'internal'], 'denyBody'],
    ],
    'GET /api/exposure/ip-perspective' => [['GET', '/api/exposure/ip-perspective?ip=10.20.30.1', null, 'any']],
    'PUT /api/exposure/ip-perspective' => [['PUT', '/api/exposure/ip-perspective', ['ip' => '10.20.30.1', 'node_id' => $b['node'], 'perspective' => 'internal'], 'denyBody']],

    'GET /api/inventory/services' => [
        ['GET', '/api/inventory/services?offline=true', null, 'any'],
        ['GET', "/api/inventory/services?offline=true&subnet_id={$b['subnet']}", null, 'any'],
        ['GET', "/api/inventory/services?offline=true&tag={$b['tag']}", null, 'any'],
        ['GET', '/api/inventory/services?offline=true&exposure=any', null, 'any'],
    ],
    'GET /api/inventory/services/export' => [['GET', '/api/inventory/services/export?format=csv&offline=true', null, 'any'], ['GET', '/api/inventory/services/export?format=json&offline=true', null, 'any']],
    'GET /api/inventory/software' => [['GET', '/api/inventory/software?offline=true', null, 'any']],
    'GET /api/inventory/certificates' => [['GET', '/api/inventory/certificates?offline=true', null, 'any'], ['GET', "/api/inventory/certificates?offline=true&subnet_id={$b['subnet']}", null, 'any']],
    'GET /api/inventory/certificates/export' => [['GET', '/api/inventory/certificates/export?format=csv&offline=true', null, 'any'], ['GET', '/api/inventory/certificates/export?format=json&offline=true', null, 'any']],
    'GET /api/inventory/filters' => [['GET', '/api/inventory/filters', null, 'any']],

    'GET /api/scanners' => [['GET', '/api/scanners', null, 'any']],
    'POST /api/scanners' => [['POST', '/api/scanners', ['name' => 'edge-1', 'kind' => 'internal'], 'any']],
    'PUT /api/scanners/(\d+)' => [['PUT', "/api/scanners/{$b['node']}", ['name' => 'hijack'], 'deny']],
    'POST /api/scanners/(\d+)/rotate' => [['POST', "/api/scanners/{$b['node']}/rotate", null, 'deny']],
    'POST /api/scanners/(\d+)/revoke' => [['POST', "/api/scanners/{$b['node']}/revoke", null, 'deny']],
    'DELETE /api/scanners/(\d+)' => [['DELETE', "/api/scanners/{$b['node']}", null, 'deny']],
    'PUT /api/scanners/(\d+)/sharing' => [
        ['PUT', "/api/scanners/{$b['node']}/sharing", ['shared' => true], 'deny'],
        ['PUT', "/api/scanners/{$a['node']}/sharing", ['shared' => true], 'deny'],
    ],
    'GET /api/scanners/tailnet' => [['GET', '/api/scanners/tailnet', null, 'any']],
    'POST /api/scanners/(\d+)/deploy' => [['POST', "/api/scanners/{$b['node']}/deploy", ['method' => 'ssh_key', 'host' => '127.0.0.1', 'port' => 22, 'username' => 'root'], 'deny']],
    'GET /api/scanners/(\d+)/deploys' => [['GET', "/api/scanners/{$b['node']}/deploys", null, 'deny']],
    'POST /api/scanners/(\d+)/retrust' => [['POST', "/api/scanners/{$b['node']}/retrust", null, 'deny']],
    'DELETE /api/scanners/(\d+)/credentials' => [['DELETE', "/api/scanners/{$b['node']}/credentials", null, 'deny']],
    'GET /api/scanner-deploys/(\d+)' => [['GET', "/api/scanner-deploys/{$b['deploy']}", null, 'deny']],
    'GET /api/scanner-deploys/(\d+)/stream' => [['GET', "/api/scanner-deploys/{$b['deploy']}/stream", null, 'deny']],

    'POST /api/agent/heartbeat' => 'agent',
    'POST /api/agent/claim' => 'agent',
    'POST /api/agent/progress' => 'agent',
    'POST /api/agent/results' => 'agent',
    'GET /api/agent/bundle' => 'agent',

    'GET /api/auth/sso' => [['GET', '/api/auth/sso', null, 'any']],
    'POST /api/auth/sso/([a-z0-9-]+)/link' => [['POST', "/api/auth/sso/{$b['sso_slug']}/link", ['password' => PASSWORD], 'deny']],
    'POST /api/auth/sso/([a-z0-9-]+)/confirm' => [['POST', "/api/auth/sso/{$b['sso_slug']}/confirm", null, 'deny']],
    'DELETE /api/auth/sso/([a-z0-9-]+)' => [['DELETE', "/api/auth/sso/{$b['sso_slug']}", ['password' => PASSWORD], 'deny']],
    'GET /api/dashboard/client' => [['GET', '/api/dashboard/client', null, 'any']],
    'GET /api/dashboard/activity' => [['GET', '/api/dashboard/activity', null, 'any']],
    'GET /api/dashboard/trends' => [['GET', '/api/dashboard/trends', null, 'any']],
    'GET /api/dashboard/health' => [['GET', '/api/dashboard/health', null, 'any']],
    'GET /api/dashboard' => [['GET', '/api/dashboard', null, 'any']],
    'GET /api/health' => [['GET', '/api/health', null, 'any']],

    'GET /api/settings/sign-in-policy' => [['GET', '/api/settings/sign-in-policy', null, 'any']],
    'PUT /api/settings/sign-in-policy' => [['PUT', '/api/settings/sign-in-policy', ['require_2fa' => 'off'], 'any']],
    'GET /api/settings' => [['GET', '/api/settings', null, 'any']],
    'PUT /api/settings' => [['PUT', '/api/settings', ['alert_subnet_threshold' => '82'], 'any'], ['PUT', '/api/settings', ['ping_monitor_interval' => 15], 'any']],
    'GET /api/settings/ignored-ranges' => [['GET', '/api/settings/ignored-ranges', null, 'any']],
    'PUT /api/settings/ignored-ranges' => [['PUT', '/api/settings/ignored-ranges', ['classes' => ['private_ipv4' => false], 'custom' => '203.0.113.0/24'], 'any']],
    'DELETE /api/settings/ignored-ranges' => [['DELETE', '/api/settings/ignored-ranges', null, 'any']],
    'GET /api/settings/scan-alerts' => [['GET', '/api/settings/scan-alerts', null, 'any']],
    'PUT /api/settings/scan-alerts' => [['PUT', '/api/settings/scan-alerts', ['changes' => ['enabled' => false], 'certificates' => ['enabled' => false, 'days' => [1]]], 'any']],
    'GET /api/settings/mail' => [['GET', '/api/settings/mail', null, 'any']],
    'PUT /api/settings/mail' => [['PUT', '/api/settings/mail', ['from_name' => 'Hijack'], 'any'], ['PUT', '/api/settings/mail', ['host' => '', 'username' => '', 'clear_password' => true, 'from_address' => ''], 'any']],
    'DELETE /api/settings/mail' => [['DELETE', '/api/settings/mail', null, 'any']],
    'POST /api/settings/mail/test' => [['POST', '/api/settings/mail/test', ['to' => 'rcpt@example.com'], 'any']],
    'GET /api/settings/sso' => [['GET', '/api/settings/sso', null, 'any']],
    'PUT /api/settings/sso' => [['PUT', '/api/settings/sso', ['password_login' => false, 'password' => 'not-the-password'], 'any']],
    'POST /api/settings/sso/providers' => [['POST', '/api/settings/sso/providers', ['type' => 'oidc', 'slug' => $b['sso_slug'], 'label' => 'Hijack', 'issuer' => 'https://id.example.com', 'client_id' => 'x', 'password' => 'not-the-password'], 'any']],
    'PUT /api/settings/sso/providers/(\d+)' => [['PUT', "/api/settings/sso/providers/{$b['sso']}", ['label' => 'Hijack', 'password' => PASSWORD], 'deny']],
    'DELETE /api/settings/sso/providers/(\d+)' => [['DELETE', "/api/settings/sso/providers/{$b['sso']}", ['password' => PASSWORD], 'deny']],
    'POST /api/settings/sso/providers/(\d+)/test' => [['POST', "/api/settings/sso/providers/{$b['sso']}/test", null, 'deny']],
    'GET /api/settings/sso/providers/(\d+)/links' => [['GET', "/api/settings/sso/providers/{$b['sso']}/links", null, 'deny']],
    'DELETE /api/settings/sso/providers/(\d+)/links/(\d+)' => [
        ['DELETE', "/api/settings/sso/providers/{$b['sso']}/links/{$b['sso_link']}", null, 'deny'],
        ['DELETE', "/api/settings/sso/providers/{$a['sso']}/links/{$b['sso_link']}", null, 'deny'],
    ],
    'GET /api/settings/notification-delivery' => [['GET', '/api/settings/notification-delivery', null, 'any']],
    'PUT /api/settings/notification-delivery' => [['PUT', '/api/settings/notification-delivery', ['log_days' => 7], 'any'], ['PUT', '/api/settings/notification-delivery', ['email' => ['users' => [$b['users']['admin']]]], 'denyBody']],
    'POST /api/settings/notification-delivery/test' => [['POST', '/api/settings/notification-delivery/test', ['channel' => 'webhook'], 'any']],
    'GET /api/settings/notification-delivery/log' => [['GET', '/api/settings/notification-delivery/log', null, 'any']],

    'GET /api/groups' => [['GET', '/api/groups', null, 'any']],
    'POST /api/groups' => [['POST', '/api/groups', ['name' => 'COLO-01'], 'any']],
    'POST /api/groups/(\d+)/members' => [
        ['POST', "/api/groups/{$b['group']}/members", ['ip_ids' => [$a['ips'][4]]], 'deny'],
        ['POST', "/api/groups/{$a['group']}/members", ['ip_ids' => [$b['ips'][4]]], 'denyBody'],
    ],
    'DELETE /api/groups/(\d+)/members' => [
        ['DELETE', "/api/groups/{$b['group']}/members", ['ip_ids' => [$b['ips'][1]]], 'deny'],
        ['DELETE', "/api/groups/{$a['group']}/members", ['ip_ids' => [$b['ips'][1]]], 'any'],
    ],
    'GET /api/groups/(\d+)' => [['GET', "/api/groups/{$b['group']}", null, 'deny']],
    'PUT /api/groups/(\d+)' => [['PUT', "/api/groups/{$b['group']}", ['name' => 'hijack'], 'deny']],
    'DELETE /api/groups/(\d+)' => [['DELETE', "/api/groups/{$b['group_only']}", null, 'deny']],

    'GET /api/search' => [['GET', '/api/search?q=10.20.30', null, 'any'], ['GET', '/api/search?q=' . urlencode(MARK_B), null, 'any']],

    'GET /api/ports' => [['GET', '/api/ports', null, 'any']],
    'POST /api/ports' => [['POST', '/api/ports', ['port' => '9998', 'service' => 'x', 'product' => 'y'], 'any']],
    'DELETE /api/ports/(\d+)' => [['DELETE', "/api/ports/{$b['port']}", null, 'deny']],

    'GET /api/users' => [['GET', '/api/users', null, 'any']],
    'POST /api/users' => [['POST', '/api/users', ['username' => 'a-new-client', 'password' => 'long-enough-1', 'role' => 'client', 'group_id' => $b['group']], 'denyBody']],
    'GET /api/roles' => [['GET', '/api/roles', null, 'any']],
    'GET /api/acl' => [['GET', '/api/acl', null, 'any']],
    'POST /api/acl/save' => [['POST', '/api/acl/save', ['role' => 'auditor', 'permissions' => ['ips' => ['read' => true, 'write' => true]]], 'any']],
    'POST /api/acl/roles' => [['POST', '/api/acl/roles', ['label' => 'Auditor two'], 'any']],
    'DELETE /api/acl/roles/([a-z0-9_]+)' => [['DELETE', '/api/acl/roles/auditor', null, 'any']],
    'PUT /api/users/(\d+)' => [
        ['PUT', "/api/users/{$b['users']['viewer']}", ['role' => 'admin'], 'deny'],
        ['PUT', "/api/users/{$a['users']['client']}", ['group_id' => $b['group']], 'denyBody'],
    ],
    'DELETE /api/users/(\d+)' => [['DELETE', "/api/users/{$b['users']['operator']}", null, 'deny']],

    'GET /api/audit/stats' => [['GET', '/api/audit/stats', null, 'any']],
    'GET /api/audit/export' => [['GET', '/api/audit/export?format=csv&days=30', null, 'any'], ['GET', '/api/audit/export?format=json&days=30', null, 'any']],
    'GET /api/audit' => [['GET', '/api/audit', null, 'any'], ['GET', '/api/audit?target=' . urlencode(MARK_B), null, 'any']],

    'GET /api/tags/ip/(\d+)' => [['GET', "/api/tags/ip/{$b['ips'][1]}", null, 'deny']],
    'POST /api/tags/ip/(\d+)' => [
        ['POST', "/api/tags/ip/{$b['ips'][2]}", ['tag_ids' => [$a['tag']]], 'deny'],
        ['POST', "/api/tags/ip/{$a['ips'][2]}", ['tag_ids' => [$b['tag']]], 'denyBody'],
    ],
    'DELETE /api/tags/ip/(\d+)/(\d+)' => [['DELETE', "/api/tags/ip/{$b['ips'][1]}/{$b['tag']}", null, 'deny']],
    'GET /api/tags' => [['GET', '/api/tags', null, 'any']],
    'POST /api/tags' => [['POST', '/api/tags', ['name' => 'shared-tag'], 'any']],
    'DELETE /api/tags/(\d+)' => [['DELETE', "/api/tags/{$b['tag_only']}", null, 'deny']],

    'GET /api/apikeys' => [['GET', '/api/apikeys', null, 'any']],
    'POST /api/apikeys' => [['POST', '/api/apikeys', ['name' => 'extra'], 'any']],
    'DELETE /api/apikeys/(\d+)' => [['DELETE', "/api/apikeys/{$b['key_ids']['viewer']}", null, 'deny']],

    'GET /api/history/ip/(\d+)' => [['GET', "/api/history/ip/{$b['ips'][1]}", null, 'deny']],
    'GET /api/history/recent' => [['GET', '/api/history/recent', null, 'any'], ['GET', "/api/history/recent?subnet_id={$b['subnet']}", null, 'any']],
    'GET /api/history/stats' => [['GET', '/api/history/stats', null, 'any']],
    'GET /api/history/timeline' => [['GET', '/api/history/timeline?days=30', null, 'any']],
    'GET /api/history/export/subnet/(\d+)' => [['GET', "/api/history/export/subnet/{$b['subnet']}?format=csv", null, 'deny']],
    'GET /api/history/export/all' => [['GET', '/api/history/export/all?format=csv', null, 'any'], ['GET', '/api/history/export/all?format=json', null, 'any']],
    'GET /api/history/export' => [['GET', '/api/history/export?format=csv&days=30', null, 'any'], ['GET', '/api/history/export?format=json&days=30', null, 'any']],
    'GET /api/history/scan-diff' => [['GET', "/api/history/scan-diff?scan1={$b['job']}&scan2={$b['job2']}", null, 'denyBody']],
    'GET /api/export/all' => [['GET', '/api/export/all?format=csv', null, 'any']],
    'GET /api/export/subnet/(\d+)' => [['GET', "/api/export/subnet/{$b['subnet']}?format=json", null, 'deny']],
    'GET /api/export/scan-diff' => [['GET', "/api/export/scan-diff?scan1={$b['job']}&scan2={$b['job2']}", null, 'denyBody']],

    'GET /api/ping/targets' => [['GET', '/api/ping/targets', null, 'any']],
    'POST /api/ping/targets' => [['POST', '/api/ping/targets', ['ip_id' => $b['ips'][5]], 'denyBody']],
    'DELETE /api/ping/targets/(\d+)' => [['DELETE', "/api/ping/targets/{$b['ips'][1]}", null, 'deny']],
    'GET /api/ping/history/(\d+)' => [['GET', "/api/ping/history/{$b['ips'][1]}", null, 'deny']],
    'POST /api/ping/history/prune' => [['POST', '/api/ping/history/prune', [], 'any']],

    'GET /api/notifications/preview' => [['GET', '/api/notifications/preview', null, 'any']],
    'PUT /api/notifications/read-all' => [['PUT', '/api/notifications/read-all', null, 'any']],
    'DELETE /api/notifications/clear' => [['DELETE', '/api/notifications/clear', null, 'any']],
    'PUT /api/notifications/(\d+)/read' => [['PUT', "/api/notifications/{$b['notification']}/read", null, 'deny']],
    'PUT /api/notifications/(\d+)/dismiss' => [['PUT', "/api/notifications/{$b['notification']}/dismiss", null, 'deny']],
    'DELETE /api/notifications/(\d+)' => [['DELETE', "/api/notifications/{$b['notification']}", null, 'deny']],
    'GET /api/notifications/settings' => [['GET', '/api/notifications/settings', null, 'any']],
    'GET /api/notifications/groups/(\d+)' => [['GET', "/api/notifications/groups/{$b['occurrence']}", null, 'deny']],
    'PUT /api/notifications/groups/(\d+)/read' => [['PUT', "/api/notifications/groups/{$b['occurrence']}/read", null, 'deny']],
    'PUT /api/notifications/groups/(\d+)/dismiss' => [['PUT', "/api/notifications/groups/{$b['occurrence']}/dismiss", null, 'deny']],
    'DELETE /api/notifications/groups/(\d+)' => [['DELETE', "/api/notifications/groups/{$b['occurrence']}", null, 'deny']],
    'GET /api/notifications' => [['GET', '/api/notifications', null, 'any'], ['GET', '/api/notifications?search=' . urlencode(MARK_B), null, 'any']],

    'GET /api/tools/traceroute' => [['GET', '/api/tools/traceroute?ip=127.0.0.1', null, 'any']],
    'POST /api/virtualizor/sync' => [['POST', '/api/virtualizor/sync', null, 'upstream']],
    'GET /api/virtualizor/status' => [['GET', '/api/virtualizor/status', null, 'any']],

    'GET /api/virtualizor/servers' => [['GET', '/api/virtualizor/servers', null, 'any']],
    'POST /api/virtualizor/test/(\d+)' => [['POST', "/api/virtualizor/test/{$b['virt']}", null, 'deny']],
    'GET /api/virtualizor/vps/(\d+)' => [['GET', "/api/virtualizor/vps/{$b['virt']}", null, 'deny']],
    'GET /api/virtualizor/synced' => [['GET', '/api/virtualizor/synced', null, 'any']],
    'POST /api/virtualizor/sso/(\d+)' => [['POST', "/api/virtualizor/sso/{$b['ips'][4]}", null, 'deny']],
    'GET /api/virtualizor/vps' => [['GET', '/api/virtualizor/vps', null, 'any'], ['GET', "/api/virtualizor/vps?server={$b['virt']}", null, 'any']],
    'GET /api/virtualizor/ips/(\d+)' => [['GET', "/api/virtualizor/ips/{$b['ips'][4]}", null, 'deny']],
    'POST /api/virtualizor/orphans/(\d+)' => [['POST', "/api/virtualizor/orphans/{$b['ips'][4]}", ['action' => 'free'], 'deny']],
    'GET /api/virtualizor/guests/(\d+)/detail' => [['GET', "/api/virtualizor/guests/{$b['vps']}/detail", null, 'deny']],
    'POST /api/virtualizor/guests/(\d+)/power' => [['POST', "/api/virtualizor/guests/{$b['vps']}/power", ['action' => 'stop'], 'deny']],
    'POST /api/virtualizor/guests/(\d+)/console' => [['POST', "/api/virtualizor/guests/{$b['vps']}/console", null, 'deny']],
    'PUT /api/virtualizor/guests/(\d+)/notes' => [['PUT', "/api/virtualizor/guests/{$b['vps']}/notes", ['notes' => 'hijack'], 'deny']],
    'PUT /api/virtualizor/guests/(\d+)/tags' => [['PUT', "/api/virtualizor/guests/{$b['vps']}/tags", ['tags' => ['hijack']], 'deny']],
    'PUT /api/virtualizor/settings' => [['PUT', '/api/virtualizor/settings', ['interval' => '360', 'stale_policy' => 'flag'], 'any']],
    'POST /api/virtualizor/servers/test' => [['POST', '/api/virtualizor/servers/test', ['id' => $b['virt']], 'denyBody']],
    'POST /api/virtualizor/servers' => [['POST', '/api/virtualizor/servers', ['name' => 'virt-shared', 'host' => 'virt-shared.invalid', 'key' => 'k', 'pass' => 'p'], 'any']],
    'PUT /api/virtualizor/servers/(\d+)' => [['PUT', "/api/virtualizor/servers/{$b['virt']}", ['name' => 'hijack', 'host' => 'hijack.invalid'], 'deny']],
    'DELETE /api/virtualizor/servers/(\d+)' => [['DELETE', "/api/virtualizor/servers/{$b['virt']}", null, 'deny']],
    'POST /api/virtualizor/servers/(\d+)/sso' => [['POST', "/api/virtualizor/servers/{$b['virt']}/sso", null, 'deny']],

    'GET /api/proxmox/servers' => [['GET', '/api/proxmox/servers', null, 'any']],
    'POST /api/proxmox/servers/test' => [['POST', '/api/proxmox/servers/test', ['id' => $b['pve'], 'name' => 'probe', 'host' => 'pve-b.invalid', 'token_id' => 'roxipam@pve!sync'], 'denyBody']],
    'POST /api/proxmox/servers' => [['POST', '/api/proxmox/servers', ['name' => 'pve-shared', 'host' => 'pve-shared.invalid', 'token_id' => 'roxipam@pve!sync', 'secret' => '11111111-2222-4333-8444-555555555555'], 'any']],
    'PUT /api/proxmox/servers/(\d+)' => [['PUT', "/api/proxmox/servers/{$b['pve']}", ['name' => 'hijack', 'host' => 'hijack.invalid', 'token_id' => 'roxipam@pve!sync'], 'deny']],
    'DELETE /api/proxmox/servers/(\d+)' => [['DELETE', "/api/proxmox/servers/{$b['pve']}", null, 'deny']],
    'POST /api/proxmox/test/(\d+)' => [['POST', "/api/proxmox/test/{$b['pve']}", null, 'deny']],
    'POST /api/proxmox/sync' => [['POST', '/api/proxmox/sync', null, 'upstream']],
    'PUT /api/proxmox/settings' => [['PUT', '/api/proxmox/settings', ['interval' => '0', 'stale_policy' => 'orphan'], 'any']],
    'GET /api/proxmox/guests' => [['GET', '/api/proxmox/guests', null, 'any'], ['GET', "/api/proxmox/guests?server={$b['pve']}", null, 'deny']],
    'PUT /api/proxmox/guests/(\d+)/ips' => [['PUT', "/api/proxmox/guests/{$b['guest']}/ips", ['ips' => ['10.20.30.5']], 'deny']],
    'POST /api/proxmox/guests/(\d+)/power' => [['POST', "/api/proxmox/guests/{$b['guest']}/power", ['action' => 'stop'], 'deny']],
    'POST /api/proxmox/guests/(\d+)/console' => [['POST', "/api/proxmox/guests/{$b['guest']}/console", null, 'deny']],
    'GET /api/proxmox/guests/(\d+)/detail' => [['GET', "/api/proxmox/guests/{$b['guest']}/detail", null, 'deny']],
    'PUT /api/proxmox/guests/(\d+)/notes' => [['PUT', "/api/proxmox/guests/{$b['guest']}/notes", ['notes' => 'hijack'], 'deny']],
    'PUT /api/proxmox/guests/(\d+)/tags' => [['PUT', "/api/proxmox/guests/{$b['guest']}/tags", ['tags' => ['hijack']], 'deny']],
    'GET /api/proxmox/ips/(\d+)' => [['GET', "/api/proxmox/ips/{$b['ips'][6]}", null, 'deny']],
    'POST /api/proxmox/orphans/(\d+)' => [['POST', "/api/proxmox/orphans/{$b['ips'][6]}", ['action' => 'free'], 'deny']],

    'GET /admin' => [['GET', '/admin', null, 'any']],
    'GET /admin/login' => [['GET', '/admin/login', null, 'any']],
    'GET /admin/branding' => [['GET', '/admin/branding', null, 'any']],

    'GET /logo.png' => [['GET', '/logo.png', null, 'any']],
    'GET /favicon.ico' => [['GET', '/favicon.ico', null, 'any']],
    'GET /manifest.webmanifest' => [['GET', '/manifest.webmanifest', null, 'any']],
    'GET /pwa/([a-z0-9-]+)\.png' => [['GET', '/pwa/icon-192.png', null, 'any']],
    'GET /apple-touch-icon.png' => [['GET', '/apple-touch-icon.png', null, 'any']],
    'GET /apple-touch-icon-precomposed.png' => [['GET', '/apple-touch-icon-precomposed.png', null, 'any']],
    'GET /sw.js' => [['GET', '/sw.js', null, 'any']],
    'GET /offline' => [['GET', '/offline', null, 'any']],

    'POST /login' => [['POST', '/login', ['__form' => ['username' => 'no-such-user', 'password' => 'wrong-password']], 'any']],
    'GET /login/2fa' => [['GET', '/login/2fa', null, 'any']],
    'POST /login/2fa' => [['POST', '/login/2fa', ['__form' => ['code' => '123456']], 'any']],
    'POST /login/2fa/resend' => [['POST', '/login/2fa/resend', ['__form' => []], 'any']],
    'GET /auth/oidc/([a-z0-9-]+)' => [['GET', "/auth/oidc/{$b['sso_slug']}", null, 'any']],
    'GET /auth/oidc/([a-z0-9-]+)/callback' => [['GET', "/auth/oidc/{$b['sso_slug']}/callback?state=x&code=y", null, 'any']],
    'GET /two-factor-setup' => [['GET', '/two-factor-setup', null, 'any']],
    'GET /verify-email' => [['GET', '/verify-email?token=' . str_repeat('A', 43), null, 'any']],
    'POST /verify-email' => [['POST', '/verify-email', ['__form' => ['token' => str_repeat('A', 43)]], 'any']],
    'GET /.well-known/change-password' => [['GET', '/.well-known/change-password', null, 'any']],

    'GET /setup' => [['GET', '/setup', null, 'any']],
    'POST /setup' => [['POST', '/setup', ['__form' => ['username' => 'intruder', 'password' => 'long-enough-1', 'password_confirm' => 'long-enough-1']], 'any']],
];
foreach (['/login', '/', '/subnets', '/scan', '/ip-requests', '/groups', '/history', '/alerts', '/settings', '/health', '/users', '/permissions', '/tags', '/audit', '/virtualizor', '/proxmox', '/branding', '/scanners', '/exposure', '/inventory', '/certificates', '/tenants', '/domains', '/super-admins', '/system', '/security', '/help'] as $page) {
    $cases["GET {$page}"] = [['GET', $page, null, 'any']];
}
$cases['GET /subnets/detail'] = [['GET', "/subnets/detail?id={$b['subnet']}", null, 'any']];
$cases['GET /groups/detail'] = [['GET', "/groups/detail?id={$b['group']}", null, 'any']];
$cases['GET /console/proxmox/(\d+)'] = [['GET', "/console/proxmox/{$b['guest']}", null, 'any']];
$cases['GET /console/virtualizor/(\d+)'] = [['GET', "/console/virtualizor/{$b['vps']}", null, 'any']];
$cases['GET /ip/detail'] = [['GET', "/ip/detail?id={$b['ips'][1]}", null, 'any']];
$cases['GET /help/(.+)'] = [['GET', '/help/getting-started/install', null, 'any'], ['GET', '/help/..%2f..%2f.env', null, 'any'], ['GET', '/help/guides/tenants.md', null, 'any']];
$cases['GET /help/search-index.json'] = [['GET', '/help/search-index.json', null, 'any']];
$cases['GET /help/assets/(.+)'] = [['GET', '/help/assets/..%2f..%2f..%2f.env', null, 'any'], ['GET', '/help/assets/missing.png', null, 'any']];

$routes = [];
preg_match_all("/\\\$router->(get|post|put|delete)\\('([^']+)'/", (string) file_get_contents($root . '/src/routes.php'), $rm, PREG_SET_ORDER);
foreach ($rm as $r) {
    $routes[strtoupper($r[1]) . ' ' . $r[2]] = true;
}
foreach (array_keys($routes) as $route) {
    $ok(isset($cases[$route]), "route {$route} has an isolation case");
}
foreach (array_keys($cases) as $route) {
    $ok(isset($routes[$route]), "case {$route} matches a route in src/routes.php");
}

$expectations = ['deny' => $deny, 'denyBody' => $denyBody];
$order = array_keys($cases);
usort($order, static fn ($x, $y) => (str_starts_with($x, 'GET ') ? 0 : 1) <=> (str_starts_with($y, 'GET ') ? 0 : 1));
$requests = 0;
foreach ($order as $route) {
    $list = $cases[$route];
    if (!is_array($list)) {
        continue;
    }
    $write = !str_starts_with($route, 'GET ');
    $before = $write ? $checksum($tidB) : null;
    foreach ($list as [$method, $path, $body, $expect]) {
        foreach ($identities as $label => $who) {
            if (in_array($route, ['POST /api/auth/login', 'POST /login'], true) || str_contains($route, '/api/auth/sso/')) {
                $q('DELETE FROM auth_throttle');
            }
            $stream = str_ends_with(parse_url($path, PHP_URL_PATH) ?: '', '/stream');
            $r = $http($method, $path, $body, $who, $stream ? 8 : 30);
            $requests++;
            $tag = "{$label} {$method} {$path}";
            $upstreamFailed = $expect === 'upstream' && $r['status'] === 502;
            $ok($r['status'] > 0 && ($r['status'] < 500 || $upstreamFailed), "{$tag}: status {$r['status']} " . substr(trim($r['body']), 0, 200));
            $found = $leak($r['body']);
            $ok($found === null, "{$tag}: response contains tenant-B data ({$found})");
            if (isset($expectations[$expect]) && $r['status'] > 0) {
                $ok(in_array($r['status'], $expectations[$expect], true), "{$tag}: expected " . implode('/', $expectations[$expect]) . ", got {$r['status']} " . substr(trim($r['body']), 0, 160));
            }
        }
    }
    if ($write) {
        $after = $checksum($tidB);
        $ok($before === $after, "{$route}: tenant B rows changed: " . $diff($before, $after));
    }
}
fwrite(STDOUT, "   {$requests} requests\n");
$q('DELETE FROM auth_throttle');

// Logout, run last because it ends the session.
$before = $checksum($tidB);
$throwaway = ['session' => (string) $login($A['usernames']['viewer'])];
$r = $http('POST', '/api/auth/logout', null, $throwaway);
$ok($r['status'] === 200, "POST /api/auth/logout: status {$r['status']}");
$ok($before === $checksum($tidB), 'anonymous routes left tenant B unchanged');

// ---------------------------------------------------------------------------------------------
$step('Phase 3: host -> tenant, wrong-domain login, super-admin switching, API keys per host, suspension');
$aHost = $A['domain_name'];
$branding = static fn (?string $host): string => (string) (json_decode($http('GET', '/api/branding', null, $host !== null ? ['host' => $host] : null)['body'], true)['footer_text'] ?? '');
$ok($branding($bHost) === 'Footer ' . MARK_B, "the login page at {$bHost} carries tenant B's branding (" . $branding($bHost) . ')');
$ok($branding($aHost) === 'Footer ' . MARK_A, "the login page at {$aHost} carries tenant A's branding");
$ok($branding(null) === 'Footer ' . MARK_A, 'an unmapped host (127.0.0.1) lands in the default tenant A');
$ok($branding('WWW.' . strtoupper($bHost) . ':8443') === 'Footer ' . MARK_B, 'the host is normalised (case, www., port) before the lookup');

$attempt = static function (string $username, string $password, ?string $host) use ($http): array {
    $r = $http('POST', '/api/auth/login', ['username' => $username, 'password' => $password], $host !== null ? ['host' => $host] : null);
    $cookie = null;
    foreach ($r['headers'] as $line) {
        if (preg_match('/^Set-Cookie:\s*([^=;]+=[^;]+)/i', $line, $m)) {
            $cookie = $m[1];
        }
    }
    return [$r['status'], $r['body'], $cookie];
};
foreach ([[$A['usernames']['viewer'], $bHost], [$B['usernames']['viewer'], $aHost], [$B['usernames']['viewer'], null], [$A['usernames']['admin'], $bHost]] as [$user, $host]) {
    $q('DELETE FROM auth_throttle');
    $wrongDomain = $attempt($user, PASSWORD, $host);
    $wrongPassword = $attempt($user, 'not-the-password', $host);
    $at = $host ?? '127.0.0.1';
    $ok($wrongDomain[0] === 401 && $wrongDomain[1] === $wrongPassword[1] && $wrongDomain[0] === $wrongPassword[0], "{$user} at {$at}: the right password gets exactly the wrong-password answer ({$wrongDomain[0]} " . trim($wrongDomain[1]) . ')');
    $ok($wrongDomain[2] === null || $http('GET', '/api/auth/me', null, ['session' => $wrongDomain[2], 'host' => $host])['status'] === 401, "{$user} at {$at}: no session");
    $q('DELETE FROM auth_throttle');
}
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'auth.login_wrong_domain'")->fetchColumn() === 4, 'each wrong-domain login is a platform audit event');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_failed' AND details LIKE 'Wrong domain%'", [$tidB])->fetchColumn() === 2, "and a failed login in the user's own tenant");
$q('DELETE FROM auth_throttle');

$viewerA = $identities['viewer/session'];
$ok($http('GET', '/api/auth/me', null, $viewerA)['status'] === 200, 'A viewer session works at the unmapped host');
$ok($http('GET', '/api/auth/me', null, $viewerA + ['host' => $aHost])['status'] === 200, "and at A's own domain");
$ok($http('GET', '/api/subnets', null, $viewerA + ['host' => $bHost])['status'] === 401, "the same session cookie sent to {$bHost} is not authenticated there");
$throwaway = ['session' => (string) $login($A['usernames']['viewer'])];
$http('GET', '/api/auth/me', null, $throwaway + ['host' => $bHost]);
$ok($http('GET', '/api/auth/me', null, $throwaway)['status'] === 401, 'a session sent to another tenant\'s host is ended, not just refused');

$fixation = 'roxyfixation' . bin2hex(random_bytes(8));
$r = $http('POST', '/api/auth/login', ['username' => $A['usernames']['operator'], 'password' => PASSWORD], ['session' => 'roxy_ipam_sid=' . $fixation]);
$issued = null;
foreach ($r['headers'] as $line) {
    if (preg_match('/^Set-Cookie:\s*roxy_ipam_sid=([^;]+)/i', $line, $m)) {
        $issued = $m[1];
    }
}
$ok($r['status'] === 200 && $issued !== null && $issued !== $fixation, 'login issues a fresh session id (no session fixation)');

$rootA = ['session' => (string) $login($rootName)];
$rootB = ['session' => (string) $login($rootName, $bHost), 'host' => $bHost];
$ok($rootA['session'] !== '' && $rootB['session'] !== '', 'the super-admin logs in at both hosts');
$me = json_decode($http('GET', '/api/auth/me', null, $rootB)['body'], true) ?: [];
$ok(($me['tenant']['id'] ?? 0) === $tidB && ($me['role'] ?? '') === 'admin' && ($me['is_super_admin'] ?? false) === true && ($me['home_tenant_id'] ?? 0) === $tidA, "at {$bHost} the super-admin acts in B, as admin: " . json_encode($me));
$r = $http('GET', '/api/tenants', null, $rootA);
$tenants = json_decode($r['body'], true)['tenants'] ?? [];
$ok($r['status'] === 200 && count($tenants) === 2, 'GET /api/tenants lists both tenants for the super-admin');
$ok($http('GET', '/api/tenants', null, $identities['admin/session'])['status'] === 403, 'GET /api/tenants is refused to a tenant admin');
$ok($http('POST', '/api/tenants/switch', ['tenant_id' => $tidB], $identities['admin/session'])['status'] === 403, 'POST /api/tenants/switch is refused to a tenant admin');
$ok($http('POST', '/api/tenants/switch', ['tenant_id' => 999999], $rootA)['status'] === 404, 'switching to a missing tenant is 404');
$lists = ['/api/subnets', '/api/ips/all?limit=200', '/api/groups', '/api/users', '/api/scanners', '/api/exposure/findings', '/api/exposure/policy',
    '/api/audit', '/api/history/recent', '/api/notifications', '/api/ping/targets', '/api/virtualizor/servers', '/api/virtualizor/vps',
    '/api/apikeys', '/api/domains', '/api/dashboard', '/api/scans', '/api/search?q=host1', '/api/history/export/all?format=csv',
    '/api/inventory/services', '/api/inventory/certificates'];
// Failed logins are audited in the host tenant under the username that was typed; drop the ones
// this run typed with the other tenant's usernames so the audit list carries only its own marker.
$q("DELETE FROM audit_log WHERE action IN ('auth.login_failed', 'branding.login_failed') AND ((tenant_id = ? AND username LIKE ?) OR (tenant_id = ? AND username LIKE ?))", [$tidA, '%' . strtolower(MARK_B) . '%', $tidB, '%' . strtolower(MARK_A) . '%']);
$sees = static function (array $who, string $mark, string $other) use ($http, $lists, $A, $B): array {
    $bad = [];
    foreach ($lists as $path) {
        $r = $http('GET', $path, null, $who);
        [$mine, $theirs] = [$mark, $other];
        if ($path === '/api/domains') {
            [$mine, $theirs] = $mark === MARK_A ? [$A['domain_name'], $B['domain_name']] : [$B['domain_name'], $A['domain_name']];
        }
        if ($r['status'] !== 200 || stripos($r['body'], $mine) === false || stripos($r['body'], $theirs) !== false) {
            $bad[] = "{$path} ({$r['status']}" . (stripos($r['body'], $theirs) !== false ? ', shows the other tenant' : ', misses its own rows') . ')';
        }
    }
    return $bad;
};
$bad = $sees($rootA, MARK_A, MARK_B);
$ok(!$bad, 'before switching, every list route shows A only: ' . implode(', ', $bad));
$r = $http('POST', '/api/tenants/switch', ['tenant_id' => $tidB], $rootA);
$ok($r['status'] === 200, "the super-admin switches to B ({$r['status']})");
$bad = $sees($rootA, MARK_B, MARK_A);
$ok(!$bad, 'after switching to B, every list route shows B only: ' . implode(', ', $bad));
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'tenant.switch'")->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'tenant.switch'", [$tidB])->fetchColumn() === 1, 'the switch is audited as a platform event and in B');
$before = $checksum($tidB);
$r = $http('POST', '/api/tags', ['name' => 'made-by-super-admin'], $rootA);
$ok($r['status'] >= 200 && $r['status'] < 300 && (int) $q("SELECT COUNT(*) FROM tags WHERE tenant_id = ? AND name = 'made-by-super-admin'", [$tidB])->fetchColumn() === 1, 'a write after the switch lands in B');
$ok(str_contains((string) $q("SELECT details FROM audit_log WHERE tenant_id = ? AND action LIKE 'tag.%' ORDER BY id DESC LIMIT 1", [$tidB])->fetchColumn(), '"super_admin":true'), "the super-admin's action in B is audited there with super_admin: true");
$q("DELETE FROM tags WHERE tenant_id = ? AND name = 'made-by-super-admin'", [$tidB]);
$q("DELETE FROM audit_log WHERE tenant_id = ? AND action LIKE 'tag.%'", [$tidB]);
$r = $http('POST', '/api/tenants/switch', ['slug' => 'roxy-missing'], $rootA);
$ok($r['status'] === 404, 'switching by an unknown slug is 404');
$http('POST', '/api/tenants/switch', ['tenant_id' => $tidA], $rootA);
$bad = $sees($rootA, MARK_A, MARK_B);
$ok(!$bad, 'switching back to A shows A only again: ' . implode(', ', $bad));

$keyA = $A['keys']['viewer'];
$keyB = $B['keys']['viewer'];
$ok($http('GET', '/api/subnets', null, ['key' => $keyA])['status'] === 200, "A's API key works at the unmapped host");
$ok($http('GET', '/api/subnets', null, ['key' => $keyA, 'host' => $aHost])['status'] === 200, "A's API key works at A's domain");
$r = $http('GET', '/api/subnets', null, ['key' => $keyA, 'host' => $bHost]);
$ok($r['status'] === 403 && str_contains($r['body'], 'API key belongs to another organisation') && $leak($r['body']) === null, "A's API key at {$bHost} is 403 ({$r['status']})");
$ok($http('GET', '/api/subnets', null, ['key' => $keyB, 'host' => $aHost])['status'] === 403, "B's API key at {$aHost} is 403");
$r = $http('GET', '/api/subnets', null, ['key' => $keyB, 'host' => $bHost]);
$ok($r['status'] === 200 && str_contains($r['body'], MARK_B), "B's API key works at B's domain");
$ok($http('GET', '/api/subnets', null, ['key' => $keyA] + ['session' => 'x'])['status'] === 200, 'a key next to a bogus cookie still works');
$xt = static fn (?string $host) => ['key' => $rootKey] + ($host !== null ? ['host' => $host] : []);
$hx = static function (string $path, array $who, ?string $tenant) use ($base): array {
    $ctx = stream_context_create(['http' => ['method' => 'GET', 'ignore_errors' => true, 'header' => implode("\r\n", array_filter([
        'X-Api-Key: ' . $who['key'], isset($who['host']) ? 'Host: ' . $who['host'] : null, $tenant !== null ? 'X-Tenant: ' . $tenant : null,
    ]))]]);
    $body = (string) @file_get_contents($base . $path, false, $ctx);
    preg_match('#^HTTP/\S+\s+(\d{3})#', $http_response_header[0] ?? '', $m);
    return [(int) ($m[1] ?? 0), $body];
};
[$st, $body] = $hx('/api/subnets', $xt(null), null);
$ok($st === 200 && str_contains($body, MARK_A) && !str_contains($body, MARK_B), 'a super-admin key at the unmapped host acts in its own tenant');
[$st, $body] = $hx('/api/subnets', $xt($bHost), null);
$ok($st === 200 && str_contains($body, MARK_B) && !str_contains($body, MARK_A), "a super-admin key at {$bHost} acts in B");
[$st, $body] = $hx('/api/subnets', $xt(null), 'tenant-b');
$ok($st === 200 && str_contains($body, MARK_B) && !str_contains($body, MARK_A), 'a super-admin key with X-Tenant: tenant-b acts in B');
[$st] = $hx('/api/subnets', $xt(null), 'no-such-tenant');
$ok($st === 404, 'X-Tenant naming no tenant is 404');
[$st] = $hx('/api/subnets', ['key' => $keyA], 'tenant-b');
$ok($st === 403, "a tenant user's key with X-Tenant naming another tenant is 403");

$ok($http('POST', '/api/domains', ['domain' => 'new-a.example.test', 'provision' => false], $identities['admin/session'])['status'] === 403, 'a tenant admin cannot map domains');
$before = (string) $q('SELECT password_hash FROM users WHERE id = ?', [$rootId])->fetchColumn();
$ok($http('PUT', "/api/auth/reset-password/{$rootId}", ['newPassword' => 'taken-over-123'], $identities['admin/session'])['status'] === 403, "a tenant admin cannot reset the super-admin's password");
$ok($http('PUT', "/api/users/{$rootId}", ['password' => 'taken-over-123', 'role' => 'viewer'], $identities['admin/session'])['status'] === 403, 'or change the super-admin account');
$ok($http('DELETE', "/api/users/{$rootId}", null, $identities['admin/session'])['status'] === 403, 'or delete it');
$ok((string) $q('SELECT password_hash FROM users WHERE id = ?', [$rootId])->fetchColumn() === $before && (int) $q('SELECT COUNT(*) FROM users WHERE id = ?', [$rootId])->fetchColumn() === 1, 'the super-admin account is untouched');
$http('POST', '/api/tenants/switch', ['tenant_id' => $tidB], $rootA);
$r = $http('POST', '/api/apikeys', ['name' => 'from b', 'password' => PASSWORD], $rootA);
$ok($r['status'] === 400 && str_contains($r['body'], 'own organisation'), "a super-admin acting in B is told to create keys in their own tenant ({$r['status']})");
$http('POST', '/api/tenants/switch', ['tenant_id' => $tidA], $rootA);
$r = $http('POST', '/api/apikeys', ['name' => 'root home key', 'password' => PASSWORD], $rootA);
$ok($r['status'] >= 200 && $r['status'] < 300, "back home the super-admin creates a key ({$r['status']})");
$r = $http('POST', '/api/domains', ['domain' => 'new-a.example.test', 'provision' => false], $rootA);
$ok($r['status'] >= 200 && $r['status'] < 300, "the super-admin can ({$r['status']} " . substr($r['body'], 0, 120) . ')');
$q("DELETE FROM domains WHERE domain = 'new-a.example.test'");

[$code, $out] = $sh('bin/tenant.php suspend ' . escapeshellarg($slugA));
$ok($code === 1 && str_contains($out, 'default tenant'), 'the default tenant cannot be suspended: ' . trim($out));
$bViewer = ['session' => (string) $login($B['usernames']['viewer'], $bHost), 'host' => $bHost];
[$code, $out] = $sh('bin/tenant.php suspend tenant-b');
$ok($code === 0, 'suspend tenant-b: ' . trim($out));
$r = $http('GET', '/api/subnets', null, $bViewer);
$ok($r['status'] === 403 && str_contains($r['body'], 'suspended'), "a suspended tenant's session gets 403 ({$r['status']} " . trim($r['body']) . ')');
[$st, $body] = $attempt($B['usernames']['admin'], PASSWORD, $bHost);
$ok($st === 403 && str_contains($body, 'suspended'), "a suspended tenant's user cannot log in ({$st})");
[$st, $body] = $attempt($B['usernames']['admin'], 'not-the-password', $bHost);
$ok($st === 401, 'a wrong password at a suspended tenant is still the generic 401');
$q('DELETE FROM auth_throttle');
$ok($http('GET', '/api/subnets', null, ['key' => $keyB, 'host' => $bHost])['status'] === 403, "a suspended tenant's API key gets 403");
$r = $http('GET', '/api/subnets', null, $rootB);
$ok($r['status'] === 200 && str_contains($r['body'], MARK_B), 'a super-admin still reaches a suspended tenant');
[$code, $out] = $sh('bin/tenant.php resume tenant-b');
$ok($code === 0 && $http('GET', '/api/subnets', null, ['key' => $keyB, 'host' => $bHost])['status'] === 200, 'resume tenant-b lets its users back in: ' . trim($out));
$bAdmin = ['session' => (string) $login($B['usernames']['admin'], $bHost), 'host' => $bHost];

$q('UPDATE users SET role = ? WHERE id = ?', ['viewer', $A['users']['operator']]);
$r = $http('POST', '/api/tags', ['name' => 'demoted-write'], $identities['operator/session']);
$ok($r['status'] === 403, "a role change applies to a live session at once ({$r['status']})");
$q('UPDATE users SET role = ? WHERE id = ?', ['operator', $A['users']['operator']]);

// ---------------------------------------------------------------------------------------------
$step('Agent API: node A cannot claim or post tenant B work');
$q("UPDATE scan_jobs SET status = 'running' WHERE id = ?", [$B['job']]);
$q("UPDATE scan_assignments SET status = 'pending' WHERE id = ?", [$B['assignment']]);
$before = $checksum($tidB);
$nodeA = ['agent' => $A['node_token']];
$r = $http('POST', '/api/agent/heartbeat', ['agent' => ['version' => '1.3.1']], $nodeA);
$ok($r['status'] === 200 && $leak($r['body']) === null, "node A heartbeat: {$r['status']} " . substr($r['body'], 0, 160));
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$claimed = json_decode($r['body'], true)['assignment'] ?? null;
$ok($r['status'] === 200 && ($claimed === null || (int) $claimed['id'] !== $B['assignment']), "node A claim never returns B's assignment ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$q("UPDATE scan_assignments SET status = 'running' WHERE id = ?", [$B['assignment']]);
$before = $checksum($tidB);
$r = $http('POST', '/api/agent/progress', ['assignment_id' => $B['assignment'], 'ips_done' => 1, 'text' => 'x'], $nodeA);
$ok(in_array($r['status'], [403, 404, 409], true), "node A progress on B's assignment refused (got {$r['status']})");
$r = $http('POST', '/api/agent/results', ['assignment_id' => $B['assignment'], 'observations' => [['ip' => '10.20.30.1', 'status' => 'down']], 'done' => true], $nodeA);
$ok(in_array($r['status'], [403, 404, 409], true), "node A results on B's assignment refused (got {$r['status']})");
$r = $http('GET', '/api/agent/bundle', null, $nodeA);
$ok($r['status'] === 200 || $r['status'] === 404, "node A bundle: {$r['status']}");
$ok($before === $checksum($tidB), "agent calls by node A left tenant B unchanged: " . $diff($before, $checksum($tidB)));
$q("UPDATE scan_assignments SET status = 'done' WHERE id = ?", [$B['assignment']]);
$q("UPDATE scan_jobs SET status = 'completed' WHERE id = ?", [$B['job']]);

// ---------------------------------------------------------------------------------------------
$step('Scans in A with stub nmap: classic, multi-node with an agent; only A changes');
$workerEnv = ['NMAP_PATH' => $stubs . '/nmap', 'PING_PATH' => $stubs . '/ping', 'TENANT_GUARD' => 'enforce', 'APP_URL' => $base, 'HYPERVISOR_ALLOW_LOOPBACK' => 'true'];
$before = $checksum($tidB);
$ipsA = static fn () => $q('SELECT ip, status, last_seen, open_ports FROM ip_addresses WHERE tenant_id = ? ORDER BY id', [$tidA])->fetchAll();
$beforeA = $ipsA();
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick'], $identities['admin/session']);
$classic = (int) (json_decode($r['body'], true)['id'] ?? json_decode($r['body'], true)['job_id'] ?? 0);
$ok(in_array($r['status'], [200, 201, 202], true) && $classic > 0, "A starts a classic scan of the shared CIDR ({$r['status']} " . substr($r['body'], 0, 160) . ')');
[$code, $out] = $sh('bin/worker.php --once', null, $workerEnv);
$ok($code === 0, "worker --once exited {$code}: " . substr($out, -400));
$status = $q('SELECT status, error_message FROM scan_jobs WHERE id = ?', [$classic])->fetch();
$ok(($status['status'] ?? '') === 'completed', 'the classic scan completed: ' . json_encode($status));
$ok($ipsA() !== $beforeA, "the classic scan updated tenant A's IPs");
$ok($before === $checksum($tidB), "the classic scan left tenant B unchanged: " . $diff($before, $checksum($tidB)));

$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => array_values(array_filter([$A['local_node'], $A['node']]))], $identities['admin/session']);
$multi = (int) (json_decode($r['body'], true)['id'] ?? json_decode($r['body'], true)['job_id'] ?? 0);
$ok(in_array($r['status'], [200, 201, 202], true) && $multi > 0, "A starts a multi-node scan ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$as = json_decode($r['body'], true)['assignment'] ?? null;
$ok($r['status'] === 200 && $as !== null && (int) $as['job_id'] === $multi, "node A claims its assignment of the multi-node scan ({$r['status']} " . substr($r['body'], 0, 160) . ')');
if ($as) {
    $obs = [];
    foreach ($as['ips'] as $ip) {
        $obs[] = $ip === '10.20.30.1'
            ? ['ip' => $ip, 'status' => 'up', 'hostname' => '', 'ports' => [['port' => 3306, 'protocol' => 'tcp', 'state' => 'open', 'service' => 'mysql']], 'latency' => 3, 'os' => 'linux', 'reason' => 'syn-ack']
            : ['ip' => $ip, 'status' => 'down'];
    }
    $r = $http('POST', '/api/agent/results', ['assignment_id' => $as['id'], 'observations' => $obs, 'ips_done' => count($obs), 'done' => true], $nodeA);
    $ok($r['status'] === 200, "node A posts its results ({$r['status']} " . substr($r['body'], 0, 200) . ')');
}
for ($i = 0; $i < 3; $i++) {
    [$code, $out] = $sh('bin/worker.php --once', null, $workerEnv);
    $st = (string) $q('SELECT status FROM scan_jobs WHERE id = ?', [$multi])->fetchColumn();
    if ($st === 'completed') {
        break;
    }
}
$st = $q('SELECT status, error_message FROM scan_jobs WHERE id = ?', [$multi])->fetch();
$ok(($st['status'] ?? '') === 'completed', 'the multi-node scan completed: ' . json_encode($st) . ' ' . substr($out, -300));
$ok((int) $q('SELECT COUNT(*) FROM exposure_ports WHERE tenant_id = ? AND job_id = ?', [$tidA, $multi])->fetchColumn() > 0
    || (int) $q('SELECT COUNT(*) FROM exposure_hosts WHERE tenant_id = ? AND last_job_id = ?', [$tidA, $multi])->fetchColumn() > 0, 'exposure analysis ran for the multi-node scan in tenant A');
$ok($before === $checksum($tidB), "the multi-node scan left tenant B unchanged: " . $diff($before, $checksum($tidB)));

$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'auto_scan_interval', '1h'), (?, 'auto_scan_interval', '1h') ON DUPLICATE KEY UPDATE value = '1h'", [$tidA, $tidB]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'auto_scan_enabled', 'true') ON DUPLICATE KEY UPDATE value = 'true'", [$tidA]);
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'auto_scan_enabled', 'false') ON DUPLICATE KEY UPDATE value = 'false'", [$tidB]);
$q('UPDATE subnets SET last_scan_at = UTC_TIMESTAMP()');
$q("INSERT INTO subnets (tenant_id, name, cidr) VALUES (?, 'Auto A', '10.77.0.0/30'), (?, 'Auto B', '10.77.0.0/30')", [$tidA, $tidB]);
$jobsBefore = static fn (int $t) => (int) $q('SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = ?', [$t])->fetchColumn();
$aJobs = $jobsBefore($tidA);
[$code, $out] = $sh('bin/worker.php --once', null, $workerEnv);
$ok($code === 0 && $jobsBefore($tidA) > $aJobs, "worker --once enqueued tenant A's auto-scans: " . substr($out, -300));
for ($i = 0; $i < 3 && (int) $q("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = ? AND status IN ('pending','running','reconciling')", [$tidA])->fetchColumn() > 0; $i++) {
    $sh('bin/worker.php --once', null, $workerEnv);
}
$ok((int) $q("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = ? AND multi_node = 0 AND status <> 'completed' AND id > ?", [$tidA, $multi])->fetchColumn() === 0, "tenant A's classic auto-scans completed");
$bJobs = (int) $q("SELECT COUNT(*) FROM scan_jobs WHERE tenant_id = ? AND id > ?", [$tidB, $multi])->fetchColumn();
$ok($bJobs === 0, "tenant B (auto-scan off) got no auto-scan ({$bJobs})");

// ---------------------------------------------------------------------------------------------
$step('Shared nodes: tenant A shares edge-1 and local with B; B scans with them, results stay in B');
$q('UPDATE subnets SET auto_scan_nodes = NULL, auto_scan_external = 0');
$q("INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, 'auto_scan_enabled', 'false'), (?, 'auto_scan_enabled', 'false') ON DUPLICATE KEY UPDATE value = 'false'", [$tidA, $tidB]);
$q("UPDATE scan_jobs SET status = 'completed' WHERE status IN ('pending','running','reconciling')");
$q("UPDATE scan_assignments SET status = 'completed' WHERE status IN ('pending','running')");
$slugA = (string) $q('SELECT slug FROM tenants WHERE id = ?', [$tidA])->fetchColumn();
$nameA = (string) $q('SELECT name FROM tenants WHERE id = ?', [$tidA])->fetchColumn();
$bAdmin = ['session' => (string) $login($B['usernames']['admin'], $bHost), 'host' => $bHost];
$bOperator = ['session' => (string) $login($B['usernames']['operator'], $bHost), 'host' => $bHost];
$jobId = static fn (array $r): int => (int) (json_decode($r['body'], true)['id'] ?? 0);
$nodeIdsOf = static fn (array $r): array => array_map('intval', array_column(json_decode($r['body'], true) ?: [], 'id'));
$runWorker = static function (int $times = 1) use ($sh, $workerEnv): string {
    $out = '';
    for ($i = 0; $i < $times; $i++) {
        $out .= $sh('bin/worker.php --once', null, $workerEnv)[1];
    }
    return $out;
};
// Owner-side rows that must never change while B scans: every tenant-A table except the node rows
// themselves (heartbeats), and those on their stable columns.
$stableA = static function () use ($checksum, $tidA, $q): array {
    $c = $checksum($tidA);
    // A's own requests in between note when its sessions were last seen (at most once a minute).
    unset($c['scanner_nodes'], $c['user_sessions']);
    $c['user_sessions/stable'] = md5(json_encode($q('SELECT id, user_id, key_hash, method, created_at, revoked_at FROM user_sessions WHERE tenant_id = ? ORDER BY id', [$tidA])->fetchAll()));
    $c['scanner_nodes/stable'] = md5(json_encode($q(
        'SELECT id, name, is_local, token_hash, enabled, kind, allowed_subnets, deleted_at, deploy_credentials, privileged_desired, public_addresses, is_shared FROM scanner_nodes WHERE tenant_id = ? ORDER BY id',
        [$tidA]
    )->fetchAll()));
    return $c;
};

$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick'], $bAdmin);
$ok($r['status'] === 400 && str_contains($r['body'], 'No scanner available'), "before sharing, B (no local node) gets 'No scanner available' for a classic scan ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$ok(!array_intersect($nodeIdsOf($http('GET', '/api/scanners', null, $bAdmin)), [$A['node'], $A['local_node']]), "before sharing, B's scanner list has none of A's nodes");
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$A['node'], $B['node']]], $bAdmin);
$ok($r['status'] === 400, "before sharing, B cannot pick A's edge-1 ({$r['status']})");

$ok($http('PUT', "/api/scanners/{$A['node']}/sharing", ['shared' => true], $identities['admin/session'])['status'] === 403, "A's tenant admin cannot share a node (super-admin only)");
[$code, $out] = $sh('bin/tenant.php node share edge-1');
$ok($code === 1 && str_contains($out, '--tenant'), 'node share with a name two tenants use asks for --tenant: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php node share edge-1 --tenant ' . escapeshellarg($slugA) . ' --dry-run');
$ok($code === 0 && (int) $q('SELECT is_shared FROM scanner_nodes WHERE id = ?', [$A['node']])->fetchColumn() === 0, 'node share --dry-run changes nothing: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php node share local');
$ok($code === 0 && (int) $q('SELECT is_shared FROM scanner_nodes WHERE id = ?', [$A['local_node']])->fetchColumn() === 1, 'bin/tenant.php node share local: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php node share local');
$ok($code === 0 && str_contains($out, 'no changes'), 'sharing again is a no-op: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php node list');
$ok($code === 0 && (bool) preg_match('/local\s+' . preg_quote($slugA, '/') . '\s+yes\s+yes/', $out), 'node list shows local as shared: ' . trim($out));
$r = $http('PUT', "/api/scanners/{$A['node']}/sharing", ['shared' => true], $rootA);
$sharedBody = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && ($sharedBody['is_shared'] ?? null) === true && ($sharedBody['owned'] ?? null) === true, "the super-admin shares A's edge-1 through the API ({$r['status']} " . substr($r['body'], 0, 120) . ')');
$ok($http('PUT', "/api/scanners/{$B['node']}/sharing", ['shared' => true], $rootA)['status'] === 404, "the super-admin acting in A cannot share B's node without switching to B");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'scanner.share'")->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'scanner.share'", [$tidA])->fetchColumn() === 2, 'sharing is audited (platform for the CLI, in the owner tenant for both)');

$r = $http('GET', '/api/scanners', null, $bAdmin);
$list = json_decode($r['body'], true) ?: [];
$foreign = array_values(array_filter($list, static fn ($n) => in_array((int) $n['id'], [$A['node'], $A['local_node']], true)));
$ok(count($foreign) === 2, "B's scanner list now offers A's edge-1 and local (" . count($foreign) . ')');
$allowedKeys = ['id', 'name', 'is_local', 'enabled', 'has_token', 'kind', 'online', 'last_heartbeat_at', 'capabilities', 'public_addresses', 'learned_addresses', 'allowed_subnets', 'active_assignments', 'total_assignments', 'is_shared', 'owned', 'owner'];
foreach ($foreign as $n) {
    $ok(($n['owned'] ?? null) === false && ($n['owner'] ?? null) === $nameA && ($n['is_shared'] ?? null) === true, "{$n['name']} is marked shared by {$nameA}");
    $ok(array_diff(array_keys($n), $allowedKeys) === [] && $n['public_addresses'] === [] && $n['allowed_subnets'] === [], "{$n['name']} shows B no host, address, allowlist, transport, deploy or credential field: " . implode(',', array_diff(array_keys($n), $allowedKeys)));
}
$ok(!str_contains($r['body'], '203.0.113.10') && !str_contains($r['body'], 'deploy-' . strtolower(MARK_A)) && !str_contains($r['body'], hash('sha256', $A['node_token'])), "B's scanner list carries none of A's addresses, deploy host or token");
$r = $http('GET', '/api/scanners', null, $identities['admin/session']);
$own = array_values(array_filter(json_decode($r['body'], true) ?: [], static fn ($n) => (int) $n['id'] === $A['node']))[0] ?? [];
$ok(($own['owned'] ?? null) === true && ($own['is_shared'] ?? null) === true && isset($own['public_addresses']), "A still manages edge-1 and sees it as shared");

$stableBefore = $stableA();
foreach ([$A['node'], $A['local_node']] as $nid) {
    foreach ([
        ['PUT', "/api/scanners/{$nid}", ['name' => 'hijack', 'kind' => 'external', 'public_addresses' => ['198.18.0.1']]],
        ['PUT', "/api/scanners/{$nid}/sharing", ['shared' => false]],
        ['POST', "/api/scanners/{$nid}/rotate", null],
        ['POST', "/api/scanners/{$nid}/revoke", null],
        ['DELETE', "/api/scanners/{$nid}", null],
        ['POST', "/api/scanners/{$nid}/deploy", ['method' => 'ssh_key', 'host' => '127.0.0.1', 'port' => 22, 'username' => 'root']],
        ['GET', "/api/scanners/{$nid}/deploys", null],
        ['POST', "/api/scanners/{$nid}/retrust", null],
        ['DELETE', "/api/scanners/{$nid}/credentials", null],
    ] as [$m, $p, $bd]) {
        $r = $http($m, $p, $bd, $bAdmin);
        $ok(in_array($r['status'], [403, 404], true) && !str_contains($r['body'], 'deploy-' . strtolower(MARK_A)), "B cannot {$m} {$p} on A's shared node (got {$r['status']})");
    }
}
$ok($http('GET', "/api/scanner-deploys/{$A['deploy']}", null, $bAdmin)['status'] === 404, "B cannot read A's deploy of the shared node");
$ok($stableBefore === $stableA(), "B's attempts left tenant A unchanged: " . $diff($stableBefore, $stableA()));

$r = $http('PUT', "/api/subnets/{$B['subnet']}/perspective", ['node_id' => $A['node'], 'perspective' => 'internal'], $bAdmin);
$ok($r['status'] === 200 && (int) $q("SELECT COUNT(*) FROM scanner_perspectives WHERE tenant_id = ? AND node_id = ? AND subnet_id = ?", [$tidB, $A['node'], $B['subnet']])->fetchColumn() === 1, "B overrides the perspective of A's shared edge-1 for its own subnet ({$r['status']})");
$r = $http('PUT', '/api/exposure/ip-perspective', ['ip' => '10.20.30.2', 'node_id' => $A['node'], 'perspective' => 'external'], $bAdmin);
$ok($r['status'] === 200, "and per IP ({$r['status']})");
$r = $http('PUT', "/api/subnets/{$B['only_subnet']}/auto-scan", ['nodes' => [$A['local_node'], $B['node']], 'include_external' => false], $bAdmin);
$ok($r['status'] === 200, "B picks A's shared local for an auto-scan ({$r['status']})");
$r = $http('GET', "/api/subnets/{$B['subnet']}/scanning", null, $bAdmin);
$sc = array_values(array_filter(json_decode($r['body'], true)['nodes'] ?? [], static fn ($n) => (int) $n['id'] === $A['node']))[0] ?? [];
$ok($r['status'] === 200 && ($sc['shared_by'] ?? null) === $nameA && array_key_exists('network', $sc) && $sc['network'] === null && ($sc['override'] ?? null) === 'internal', "B's subnet scanning view lists A's edge-1 as shared, without its network, with B's override");
$ok((int) $q('SELECT COUNT(*) FROM scanner_perspectives WHERE tenant_id = ? AND node_id = ?', [$tidA, $A['node']])->fetchColumn() === 1, "B's override did not touch A's own override of edge-1");

// A consensus scan by B on its own edge-1 plus A's edge-1 and local.
$stableBefore = $stableA();
$q("UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP() WHERE id IN (?, ?)", [$A['node'], $B['node']]);
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$A['local_node'], $A['node'], $B['node']]], $bOperator);
$shared = $jobId($r);
$ok(in_array($r['status'], [200, 201], true) && $shared > 0 && (int) $q('SELECT tenant_id FROM scan_jobs WHERE id = ?', [$shared])->fetchColumn() === $tidB, "B starts a multi-node scan on B's edge-1, A's edge-1 and A's local ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$asg = $q('SELECT node_id, tenant_id FROM scan_assignments WHERE job_id = ? ORDER BY node_id', [$shared])->fetchAll();
$ok(count($asg) === 3 && count(array_filter($asg, static fn ($a) => (int) $a['tenant_id'] === $tidB)) === 3, 'its three assignments are in B');
$q("INSERT INTO settings (`key`, value) VALUES ('max_foreign_running', '0') ON DUPLICATE KEY UPDATE value = '0'");
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$ok($r['status'] === 200 && array_key_exists('assignment', json_decode($r['body'], true) ?: []) && json_decode($r['body'], true)['assignment'] === null, 'with max_foreign_running = 0, A\'s edge-1 claims none of B\'s work: ' . substr($r['body'], 0, 120));
[$code, $out] = $sh('database/migrate.php');
$ok($code === 0 && $q("SELECT value FROM settings WHERE `key` = 'max_foreign_running'")->fetchColumn() === '0', 'migrate.php keeps the unseeded system key max_foreign_running in settings: ' . substr(trim($out), -120));
// At the cap, 20+ older foreign pending assignments must not starve the owner's own newer work.
$flood = [];
foreach ([$A['node'], $A['local_node']] as $nid) {
    for ($i = 0; $i < 21; $i++) {
        $q("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, multi_node) VALUES (?, '10.20.30.7', 'quick', 'pending', 1)", [$tidB]);
        $fj = (int) $pdo->lastInsertId();
        $q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, ips_total) VALUES (?, ?, ?, 1)", [$tidB, $fj, $nid]);
        $flood[] = $fj;
    }
}
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/30', 'scan_type' => 'quick', 'nodes' => [$A['node']]], $identities['admin/session']);
$ownJob = $jobId($r);
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$ownAs = json_decode($r['body'], true)['assignment'] ?? null;
$ok($ownJob > 0 && $ownAs !== null && (int) $ownAs['job_id'] === $ownJob, "at the cap, A's edge-1 still claims A's own job behind 21 older foreign ones (" . substr($r['body'], 0, 120) . ')');
if ($ownAs) {
    $http('POST', '/api/agent/results', ['assignment_id' => $ownAs['id'], 'observations' => [], 'ips_done' => count($ownAs['ips']), 'done' => true], $nodeA);
}
$q("INSERT INTO scan_jobs (tenant_id, target, scan_type, status, multi_node) VALUES (?, '10.20.30.6', 'quick', 'pending', 1)", [$tidA]);
$ownLocalJob = (int) $pdo->lastInsertId();
$q("INSERT INTO scan_assignments (tenant_id, job_id, node_id, ips_total) VALUES (?, ?, ?, 1)", [$tidA, $ownLocalJob, $A['local_node']]);
$runWorker(1);
$ok($q('SELECT status FROM scan_assignments WHERE job_id = ?', [$ownLocalJob])->fetchColumn() === 'completed'
    && (int) $q("SELECT COUNT(*) FROM scan_assignments WHERE job_id IN (" . implode(',', $flood) . ") AND status <> 'pending'")->fetchColumn() === 0,
    "at the cap, the local worker runs A's own assignment behind 21 older foreign ones and none of those");
$q('DELETE FROM scan_jobs WHERE id IN (' . implode(',', $flood) . ')');
$q("DELETE FROM settings WHERE `key` = 'max_foreign_running'");
$stableBefore = $stableA();
$agentPost = static function (array $who, int $job) use ($http): array {
    $r = $http('POST', '/api/agent/claim', [], $who);
    $as = json_decode($r['body'], true)['assignment'] ?? null;
    if (!$as || (int) $as['job_id'] !== $job) {
        return [$r, null, null];
    }
    $obs = [];
    foreach ($as['ips'] as $ip) {
        $obs[] = $ip === '10.20.30.2'
            ? ['ip' => $ip, 'status' => 'up', 'hostname' => '', 'ports' => [['port' => 22, 'proto' => 'tcp', 'service' => 'ssh']], 'latency' => 2, 'os' => 'linux', 'reason' => 'syn-ack']
            : ['ip' => $ip, 'status' => 'down'];
    }
    return [$r, $as, $http('POST', '/api/agent/results', ['assignment_id' => $as['id'], 'observations' => $obs, 'ips_done' => count($obs), 'done' => true], $who)];
};
[$r, $as, $posted] = $agentPost($nodeA, $shared);
$ok($as !== null && (int) $q('SELECT tenant_id FROM scan_assignments WHERE id = ?', [$as['id']])->fetchColumn() === $tidB, "A's edge-1 claims B's assignment through the agent API (" . substr($r['body'], 0, 160) . ')');
$ok(($posted['status'] ?? 0) === 200, "and posts its results (" . ($posted['status'] ?? 0) . ' ' . substr($posted['body'] ?? '', 0, 160) . ')');
[$r, $asB, $postedB] = $agentPost(['agent' => $B['node_token']], $shared);
$ok(($postedB['status'] ?? 0) === 200, "B's edge-1 claims and posts its part (" . substr($r['body'], 0, 120) . ')');
$out = $runWorker(3);
$st = $q('SELECT status, error_message, result_summary FROM scan_jobs WHERE id = ?', [$shared])->fetch();
$ok(($st['status'] ?? '') === 'completed', 'the shared-node scan completed: ' . json_encode(array_slice($st ?: [], 0, 2)) . ' ' . substr($out, -300));
$ok($q("SELECT status FROM scan_assignments WHERE job_id = ? AND node_id = ?", [$shared, $A['local_node']])->fetchColumn() === 'completed', "A's local worker ran B's assignment");
$obsTenants = $q('SELECT DISTINCT tenant_id FROM scan_observations WHERE job_id = ?', [$shared])->fetchAll(PDO::FETCH_COLUMN);
$obsNodes = array_map('intval', $q('SELECT DISTINCT node_id FROM scan_observations WHERE job_id = ? ORDER BY node_id', [$shared])->fetchAll(PDO::FETCH_COLUMN));
$ok(array_map('intval', $obsTenants) === [$tidB] && count($obsNodes) === 3, 'every observation of the three nodes is in B (tenants ' . json_encode($obsTenants) . ', nodes ' . json_encode($obsNodes) . ')');
$ok((int) $q('SELECT COUNT(*) FROM exposure_hosts WHERE tenant_id = ? AND last_job_id = ?', [$tidB, $shared])->fetchColumn()
    + (int) $q('SELECT COUNT(*) FROM exposure_ports WHERE tenant_id = ? AND job_id = ?', [$tidB, $shared])->fetchColumn() > 0, 'its exposure analysis wrote B rows');
foreach ([...TenantGuard::TABLES] as $t) {
    if (in_array('job_id', $columns[$t] ?? [], true)) {
        $ok((int) $q("SELECT COUNT(*) FROM `{$t}` WHERE job_id = ? AND tenant_id <> ?", [$shared, $tidB])->fetchColumn() === 0, "no {$t} row of the scan outside B");
    }
}
$ok($stableBefore === $stableA(), "the scan changed nothing in tenant A: " . $diff($stableBefore, $stableA()));
$r = $http('GET', "/api/scans/{$shared}/comparison", null, $bAdmin);
$cmp = json_decode($r['body'], true) ?: [];
$names = array_column($cmp['nodes'] ?? [], 'name');
sort($names);
$ok($r['status'] === 200 && $names === ['edge-1', 'edge-1', 'local'] && count($cmp['rows'] ?? []) > 0, "B's comparison shows all three nodes by name (" . json_encode($names) . ')');
$ok(!str_contains($r['body'], '203.0.113.10'), "and none of A's node addresses");
$ok($http('GET', "/api/scans/{$shared}", null, $identities['admin/session'])['status'] === 404 && $http('GET', "/api/scans/{$shared}/comparison", null, $identities['admin/session'])['status'] === 404, "A cannot open B's scan that ran on A's nodes");
$aScans = $http('GET', '/api/scans?limit=500', null, $identities['admin/session'])['body'];
$ok(!in_array($shared, array_map('intval', array_column(json_decode($aScans, true) ?: [], 'id')), true), "A's scan list does not include it");
$aList = json_decode($http('GET', '/api/scanners', null, $identities['admin/session'])['body'], true) ?: [];
$aEdge = array_values(array_filter($aList, static fn ($n) => (int) $n['id'] === $A['node']))[0] ?? [];
$ok((int) ($aEdge['total_assignments'] ?? -1) === (int) $q('SELECT COUNT(*) FROM scan_assignments WHERE tenant_id = ? AND node_id = ?', [$tidA, $A['node']])->fetchColumn(), "A's job count of edge-1 counts only A's own scans");

// A classic scan by B runs on A's shared local node and lands in B.
$beforeIpsB = $q('SELECT ip, status, last_seen FROM ip_addresses WHERE tenant_id = ? ORDER BY id', [$tidB])->fetchAll();
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick'], $bAdmin);
$classicB = $jobId($r);
$ok(in_array($r['status'], [200, 201], true) && $classicB > 0, "with local shared, B starts a classic scan ({$r['status']})");
$runWorker(1);
$ok($q('SELECT status FROM scan_jobs WHERE id = ? AND tenant_id = ?', [$classicB, $tidB])->fetchColumn() === 'completed', 'the classic scan completed in B');
$ok($beforeIpsB !== $q('SELECT ip, status, last_seen FROM ip_addresses WHERE tenant_id = ? ORDER BY id', [$tidB])->fetchAll(), "and updated B's IPs");
$ok($stableBefore === $stableA(), "still nothing changed in tenant A: " . $diff($stableBefore, $stableA()));

// Unsharing: queued work fails cleanly, pickers drop the nodes, overrides and picks go.
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$A['node'], $B['node']]], $bAdmin);
$running = $jobId($r);
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$runningAs = json_decode($r['body'], true)['assignment'] ?? null;
$ok($runningAs !== null && (int) $runningAs['job_id'] === $running, "A's edge-1 is running B's next assignment");
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$A['local_node'], $B['node']]], $bAdmin);
$queuedLocal = $jobId($r);
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick'], $bAdmin);
$queuedClassic = $jobId($r);
$ok($running > 0 && $queuedLocal > 0 && $queuedClassic > 0, 'B queued a running agent assignment, a pending local assignment and a classic scan on A\'s nodes');
$r = $http('PUT', "/api/scanners/{$A['node']}/sharing", ['shared' => false], $rootA);
$ok($r['status'] === 200 && (json_decode($r['body'], true)['is_shared'] ?? null) === false, "the super-admin unshares edge-1 ({$r['status']})");
[$code, $out] = $sh('bin/tenant.php node unshare local');
$ok($code === 0 && str_contains($out, 'scan_jobs'), 'bin/tenant.php node unshare local: ' . trim($out));
$a1 = $q('SELECT status, error FROM scan_assignments WHERE job_id = ? AND node_id = ?', [$running, $A['node']])->fetch();
$ok(($a1['status'] ?? '') === 'failed' && ($a1['error'] ?? '') === 'Node no longer shared', "B's running assignment on edge-1 failed with 'Node no longer shared' (" . json_encode($a1) . ')');
$a2 = $q('SELECT status, error FROM scan_assignments WHERE job_id = ? AND node_id = ?', [$queuedLocal, $A['local_node']])->fetch();
$ok(($a2['status'] ?? '') === 'failed' && ($a2['error'] ?? '') === 'Node no longer shared', "B's pending assignment on local failed the same way");
$c = $q('SELECT status, error_message FROM scan_jobs WHERE id = ?', [$queuedClassic])->fetch();
$ok(($c['status'] ?? '') === 'failed' && ($c['error_message'] ?? '') === 'Node no longer shared', "B's queued classic scan failed the same way (" . json_encode($c) . ')');
$r = $http('POST', '/api/agent/results', ['assignment_id' => $runningAs['id'] ?? 0, 'observations' => [['ip' => '10.20.30.1', 'status' => 'down']], 'done' => true], $nodeA);
$ok($r['status'] === 409, "A's edge-1 posting to B's withdrawn assignment gets 409 ({$r['status']} " . substr($r['body'], 0, 120) . ')');
$ok(!array_intersect($nodeIdsOf($http('GET', '/api/scanners', null, $bAdmin)), [$A['node'], $A['local_node']]), "B's scanner list no longer offers A's nodes");
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$A['node'], $B['node']]], $bAdmin);
$ok($r['status'] === 400, "a new B scan on A's edge-1 is refused ({$r['status']})");
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick'], $bAdmin);
$ok($r['status'] === 400 && str_contains($r['body'], 'No scanner available'), "and a classic one gets 'No scanner available' again ({$r['status']})");
$ok((int) $q('SELECT COUNT(*) FROM scanner_perspectives WHERE tenant_id = ? AND node_id = ?', [$tidB, $A['node']])->fetchColumn() === 0
    && (int) $q('SELECT COUNT(*) FROM scanner_ip_perspectives WHERE tenant_id = ? AND node_id = ?', [$tidB, $A['node']])->fetchColumn() === 0, "B's overrides of edge-1 are gone");
$ok((int) $q('SELECT COUNT(*) FROM scanner_perspectives WHERE tenant_id = ? AND node_id = ?', [$tidA, $A['node']])->fetchColumn() === 1, "A's own override of edge-1 stays");
$ok((string) $q('SELECT auto_scan_nodes FROM subnets WHERE id = ?', [$B['only_subnet']])->fetchColumn() === json_encode([$B['node']]), "B's auto-scan pick of local is gone, its own node stays");
$r = $http('POST', '/api/scans', ['target' => '10.20.30.0/29', 'scan_type' => 'quick', 'nodes' => [$B['node'], $A['local_node']]], $bAdmin);
$ok($r['status'] === 400, "B can no longer pick local ({$r['status']})");
[$r, $asB2, $postedB2] = $agentPost(['agent' => $B['node_token']], $running);
$ok(($postedB2['status'] ?? 0) === 200, "B's own edge-1 still runs its part of the withdrawn job");
$runWorker(2);
$fin = $q('SELECT status, error_message FROM scan_jobs WHERE id = ?', [$running])->fetch();
$ok(($fin['status'] ?? '') === 'completed' && str_contains((string) $fin['error_message'], 'Node no longer shared'), 'that job reconciled with the node left and records the withdrawn one: ' . json_encode($fin));
$ok($q("SELECT COUNT(*) FROM scan_assignments WHERE tenant_id = ? AND node_id IN (?, ?) AND status IN ('pending','running')", [$tidB, $A['node'], $A['local_node']])->fetchColumn() == 0, "no B work is left queued on A's nodes");
$r = $http('POST', '/api/agent/claim', [], $nodeA);
$ok($r['status'] === 200 && (json_decode($r['body'], true)['assignment'] ?? null) === null, "A's edge-1 claims nothing of B's after unsharing");
$ok($http('GET', "/api/scans/{$shared}/comparison", null, $bAdmin)['status'] === 200, "B's history of the shared scan stays readable");

// ---------------------------------------------------------------------------------------------
$step('Ping monitor: each tenant\'s history lands in that tenant');
$ph = static fn (int $t) => (int) $q('SELECT COUNT(*) FROM ping_history WHERE tenant_id = ?', [$t])->fetchColumn();
[$pa, $pb] = [$ph($tidA), $ph($tidB)];
[$code, $out] = $sh('bin/ping-monitor.php --once', null, $workerEnv);
$ok($code === 0, "ping-monitor --once exited {$code}: " . substr($out, -300));
$ok($ph($tidA) === $pa + 2 && $ph($tidB) === $pb + 2, sprintf('ping history grew by 2 in each tenant (A %d→%d, B %d→%d)', $pa, $ph($tidA), $pb, $ph($tidB)));
$q("DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` = 'ping_monitor_enabled'", [$tidB]);
[$pa, $pb] = [$ph($tidA), $ph($tidB)];
$sh('bin/ping-monitor.php --once', null, $workerEnv);
$ok($ph($tidA) === $pa + 2 && $ph($tidB) === $pb, 'with the monitor off in B, only A is pinged');

// ---------------------------------------------------------------------------------------------
$step('Virtualizor: a sync against the stub API links only tenant A\'s IPs');
$vpsFile = sys_get_temp_dir() . '/roxipam-isolation-vps-' . getmypid() . '.json';
file_put_contents($vpsFile, json_encode(['key-a' => [['vpsid' => 501, 'hostname' => 'vm-a.example.test', 'ips' => ['10.20.30.5']]]]));
$stub = proc_open(
    'exec env STUB_VPS_FILE=' . escapeshellarg($vpsFile) . ' ' . escapeshellarg(PHP_BINARY) . ' tests/stubs/virtualizor-api.php --tls',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $serverLog . '.stub', 'a'], 2 => ['file', $serverLog . '.stub', 'a']],
    $stubPipes,
    $root
);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', 4085); $i++) {
    usleep(100_000);
}
$q("INSERT INTO settings (`key`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)");
$before = $checksum($tidB);
$r = $http('POST', '/api/virtualizor/servers', ['name' => 'stub', 'host' => '127.0.0.1', 'key' => 'key-a', 'pass' => 'x'], $identities['admin/session']);
$ok($r['status'] >= 200 && $r['status'] < 300, "A adds a Virtualizor server pointing at the stub ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$r = $http('POST', '/api/virtualizor/sync', null, $identities['admin/session'], 60);
$stubResult = array_values(array_filter(json_decode($r['body'], true)['servers'] ?? [], static fn ($x) => ($x['name'] ?? '') === 'stub'))[0] ?? [];
$ok(in_array($r['status'], [200, 502], true) && ($stubResult['status'] ?? '') === 'ok', "A Virtualizor sync of the stub server is ok ({$r['status']} " . json_encode($stubResult) . ')');
$linkedA = $q("SELECT vmid FROM ip_addresses WHERE tenant_id = ? AND ip = '10.20.30.5'", [$tidA])->fetchColumn();
$ok((string) $linkedA === '501', "the sync linked A's 10.20.30.5 to VPS 501 (vmid " . var_export($linkedA, true) . ')');
$ok($before === $checksum($tidB), "the A sync left tenant B (which also holds 10.20.30.5) unchanged: " . $diff($before, $checksum($tidB)));
proc_terminate($stub);
@unlink($vpsFile);
@unlink($serverLog . '.stub');

// ---------------------------------------------------------------------------------------------
$step('Proxmox: a sync against the fake API links only tenant A\'s IPs');
$pveState = sys_get_temp_dir() . '/roxipam-isolation-pve-' . getmypid() . '.json';
$probe = stream_socket_server('tcp://127.0.0.1:0');
$pvePort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
file_put_contents($pveState, json_encode([
    'tokens' => ['roxipam@pve!sync' => ['secret' => '11111111-2222-4333-8444-555555555555', 'privs' => ['VM.Audit', 'Sys.Audit', 'VM.GuestAgent.Audit', 'VM.PowerMgmt', 'VM.Console']]],
    'nodes' => [['node' => 'pve1', 'status' => 'online']],
    'guests' => [['vmid' => 300, 'type' => 'lxc', 'node' => 'pve1', 'name' => 'ct-a', 'status' => 'running', 'config' => ['hostname' => 'ct-a', 'net0' => 'name=eth0,bridge=vmbr0,ip=192.0.2.10/24']]],
    'faults' => [],
]));
$pve = proc_open(
    [PHP_BINARY, 'tests/fake-proxmox.php', "--listen=127.0.0.1:{$pvePort}", "--state={$pveState}"],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $serverLog . '.pve', 'a'], 2 => ['file', $serverLog . '.pve', 'a']],
    $pvePipes,
    $root
);
for ($i = 0; $i < 200 && !@fsockopen('127.0.0.1', $pvePort); $i++) {
    usleep(100_000);
}
$ok((bool) @fsockopen('127.0.0.1', $pvePort), "the fake Proxmox API listens on {$pvePort}: " . trim((string) @file_get_contents($serverLog . '.pve')));
$before = $checksum($tidB);
$q("INSERT INTO subnets (tenant_id, name, cidr) VALUES (?, 'Guest net', '192.0.2.0/24')", [$tidA]);
$q("INSERT INTO ip_addresses (tenant_id, subnet_id, ip, hostname, status, open_ports) VALUES (?, (SELECT id FROM subnets WHERE tenant_id = ? AND cidr = '192.0.2.0/24'), '192.0.2.10', 'ct-a', 'free', '[]')", [$tidA, $tidA]);
$r = $http('POST', '/api/proxmox/servers', ['name' => 'pve-fake', 'host' => "127.0.0.1:{$pvePort}", 'token_id' => 'roxipam@pve!sync', 'secret' => '11111111-2222-4333-8444-555555555555', 'verify_tls' => false], $identities['admin/session']);
$ok($r['status'] === 201, "A adds a Proxmox server pointing at the fake API ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$r = $http('POST', '/api/proxmox/sync', null, $identities['admin/session'], 60);
$pveResult = array_values(array_filter(json_decode($r['body'], true)['servers'] ?? [], static fn ($x) => ($x['name'] ?? '') === 'pve-fake'))[0] ?? [];
$ok(in_array($r['status'], [200, 502], true) && ($pveResult['status'] ?? '') === 'ok', "A Proxmox sync of the fake server is ok ({$r['status']} " . json_encode($pveResult) . ')');
$linkedA = $q("SELECT vmid FROM ip_addresses WHERE tenant_id = ? AND ip = '192.0.2.10'", [$tidA])->fetchColumn();
$ok((string) $linkedA === '300', "the sync linked A's 192.0.2.10 to guest 300 (vmid " . var_export($linkedA, true) . ')');
$ok($before === $checksum($tidB), "the A sync left tenant B (which holds the same 10.20.30.0/24 IPs) unchanged: " . $diff($before, $checksum($tidB)));
$r = $http('GET', '/api/proxmox/guests', null, $bAdmin);
$ok($r['status'] === 200 && !str_contains($r['body'], 'ct-a') && !str_contains($r['body'], 'pve-fake'), "B's guest list shows none of A's guests");
proc_terminate($pve);
@unlink($pveState);
@unlink($serverLog . '.pve');

// ---------------------------------------------------------------------------------------------
$step('Phase 4: platform admin API (tenants, domains, super-admins, system settings, moves)');
$http('POST', '/api/tenants/switch', ['tenant_id' => $tidA], $rootA);
$platform = [
    ['GET', '/api/tenants', null], ['POST', '/api/tenants', ['name' => 'Nope', 'slug' => 'nope']],
    ['PUT', "/api/tenants/{$tidB}", ['name' => 'Nope']], ['PUT', "/api/tenants/{$tidA}", ['scan_any_target' => false]],
    ['POST', "/api/tenants/{$tidB}/suspend", null], ['POST', "/api/tenants/{$tidB}/resume", null],
    ['GET', "/api/tenants/{$tidA}/movable", null], ['GET', "/api/tenants/{$tidB}/movable", null],
    ['POST', '/api/tenants/move', ['from' => $tidA, 'to' => $tidB, 'subnets' => [$A['only_subnet']], 'dry_run' => true]],
    ['GET', '/api/platform/audit', null], ['GET', '/api/platform/domains', null], ['GET', '/api/platform/users', null],
    ['PUT', "/api/platform/users/{$A['users']['viewer']}/super-admin", ['is_super_admin' => true]],
    ['PUT', "/api/platform/users/{$rootId}/super-admin", ['is_super_admin' => false]],
    ['GET', '/api/system/settings', null], ['PUT', '/api/system/settings', ['max_concurrent_scans' => 1]],
    ['POST', '/api/domains', ['domain' => 'p4.example.test', 'tenant_id' => $tidA]], ['PUT', "/api/domains/{$B['domain']}", ['tenant_id' => $tidA]],
    ['DELETE', "/api/domains/{$B['domain']}", null], ['POST', "/api/domains/{$B['domain']}/primary", null],
];
foreach (ROLES as $role) {
    $identities["{$role}/session"] = ['session' => (string) $login($A['usernames'][$role])];
}
$nonSuper = $identities + ['B admin/session' => $bAdmin, 'B admin/key' => ['key' => $B['keys']['admin'], 'host' => $bHost]];
$noKeys = static fn (array $c): array => array_diff_key($c, ['api_keys' => true]);
$beforeA = $noKeys($checksum($tidA));
$beforeB = $noKeys($checksum($tidB));
$sysBefore = $q("SELECT GROUP_CONCAT(CONCAT(`key`, '=', value) ORDER BY `key`) FROM settings")->fetchColumn();
$wrong = [];
foreach ($platform as [$m, $p, $bd]) {
    foreach ($nonSuper as $label => $who) {
        $r = $http($m, $p, $bd, $who);
        if ($r['status'] !== 403 || $leak($r['body']) !== null) {
            $wrong[] = "{$label} {$m} {$p} -> {$r['status']}";
        }
    }
}
$ok(!$wrong, 'every platform endpoint answers 403 to every tenant admin, operator, viewer and client (session and key): ' . implode(', ', array_slice($wrong, 0, 8)));
$ok($beforeA === $noKeys($checksum($tidA)) && $beforeB === $noKeys($checksum($tidB)), 'the refused platform calls changed neither tenant (API key last-used times aside): ' . $diff($beforeA, $checksum($tidA)) . ' / ' . $diff($beforeB, $checksum($tidB)));
$ok($sysBefore === $q("SELECT GROUP_CONCAT(CONCAT(`key`, '=', value) ORDER BY `key`) FROM settings")->fetchColumn(), 'and left the system settings alone');
foreach (['/tenants', '/domains', '/super-admins', '/system'] as $page) {
    $r = $http('GET', $page, null, $identities['admin/session']);
    $loc = implode(' ', array_filter($r['headers'], static fn ($h) => stripos($h, 'Location:') === 0));
    $ok($r['status'] === 302 && str_contains($loc, 'Location: /'), "a tenant admin opening {$page} is sent home ({$r['status']} {$loc})");
    $r = $http('GET', $page, null, $rootA);
    $ok($r['status'] === 200 && str_contains($r['body'], 'nav-section-platform') && str_contains($r['body'], 'id="tenant-pill"'), "the super-admin gets {$page} with the Platform nav and the tenant switcher");
}
$r = $http('GET', '/', null, $identities['admin/session']);
$ok($r['status'] === 200 && !str_contains($r['body'], 'nav-section-platform') && !str_contains($r['body'], 'tenant-pill') && str_contains($r['body'], 'class="user-tenant"'), 'a tenant admin sees no Platform nav and no switcher, only its tenant name in the sidebar');
$r = $http('GET', '/', null, $rootB);
$ok(str_contains($r['body'], 'class="tenant-strip"') && str_contains($r['body'], 'Return to'), 'a super-admin acting outside their home tenant gets the switch strip');
$r = $http('GET', '/', null, $rootA);
$ok(!str_contains($r['body'], 'class="tenant-strip"'), 'and no strip at home');

// Tenants: list with counts, create, rename, scan policy, suspend and resume.
$d = json_decode($http('GET', '/api/tenants', null, $rootA)['body'], true) ?: [];
$rowB = array_values(array_filter($d['tenants'] ?? [], static fn ($t) => $t['id'] === $tidB))[0] ?? [];
$dbCounts = [
    'users' => (int) $q('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tidB])->fetchColumn(),
    'subnets' => (int) $q('SELECT COUNT(*) FROM subnets WHERE tenant_id = ?', [$tidB])->fetchColumn(),
    'ips' => (int) $q('SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = ?', [$tidB])->fetchColumn(),
    'nodes' => (int) $q('SELECT COUNT(*) FROM scanner_nodes WHERE tenant_id = ? AND deleted_at IS NULL', [$tidB])->fetchColumn(),
];
$ok($rowB !== [] && array_intersect_key($rowB, $dbCounts) == $dbCounts && $rowB['scan_any_target'] === false, 'GET /api/tenants lists B with its users, subnets, IPs and nodes counts: ' . json_encode($rowB));
$r = $http('POST', '/api/tenants', ['name' => 'Tenant C', 'slug' => 'tenant-c', 'domain' => 'c-only.example.test'], $rootA);
$c = json_decode($r['body'], true)['tenant'] ?? [];
$tidC = (int) ($c['id'] ?? 0);
$ok($r['status'] === 201 && $tidC > 0 && $c['domains'] === ['c-only.example.test'], "the super-admin creates tenant C with a domain ({$r['status']} " . substr($r['body'], 0, 160) . ')');
$ok((int) $q('SELECT COUNT(*) FROM tags WHERE tenant_id = ?', [$tidC])->fetchColumn() === 8 && (int) $q('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tidC])->fetchColumn() === 0, 'C is seeded with the default tags and has no users');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'tenant.create' AND username = ? AND user_id = ?", [$rootName, $rootId])->fetchColumn() === 1, 'the creation is a platform audit event under the super-admin\'s name');
$ok($http('POST', '/api/tenants', ['name' => 'Again', 'slug' => 'tenant-c'], $rootA)['status'] === 409, 'a second tenant with the same slug is 409');
$ok($http('POST', '/api/tenants', ['name' => 'Bad', 'slug' => 'Bad Slug!'], $rootA)['status'] === 400, 'an invalid slug is 400');
$ok($http('POST', '/api/tenants', ['name' => 'Dup domain', 'slug' => 'dup-domain', 'domain' => $bHost], $rootA)['status'] === 409, "a new tenant cannot take B's domain");
$r = $http('PUT', "/api/tenants/{$tidC}", ['name' => 'Tenant C renamed', 'scan_any_target' => true], $rootA);
$ok($r['status'] === 200 && $q('SELECT CONCAT(name, "|", scan_any_target) FROM tenants WHERE id = ?', [$tidC])->fetchColumn() === 'Tenant C renamed|1', "rename and scan_any_target apply ({$r['status']})");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'tenant.scan_policy'", [$tidC])->fetchColumn() === 1, 'the scan policy change is audited in the tenant');
$ok($http('PUT', "/api/tenants/{$tidC}", ['name' => ''], $rootA)['status'] === 400, 'an empty name is 400');
$ok($http('PUT', '/api/tenants/999999', ['name' => 'x'], $rootA)['status'] === 404, 'an unknown tenant is 404');
$r = $http('POST', "/api/tenants/{$tidA}/suspend", null, $rootA);
$ok($r['status'] === 400 && str_contains($r['body'], 'default tenant'), "the default tenant cannot be suspended ({$r['status']})");
$ok($http('POST', "/api/tenants/{$tidB}/suspend", null, $rootA)['status'] === 200 && $q('SELECT status FROM tenants WHERE id = ?', [$tidB])->fetchColumn() === 'suspended', 'the super-admin suspends B');
$ok($http('GET', '/api/subnets', null, $bAdmin)['status'] === 403, "B's admin is shut out at once");
$ok($http('POST', "/api/tenants/{$tidB}/resume", null, $rootA)['status'] === 200 && $http('GET', '/api/subnets', null, $bAdmin)['status'] === 200, 'resuming B lets its admin back in');

// Domains: map, move between tenants, unmap.
$d = json_decode($http('GET', '/api/platform/domains', null, $rootA)['body'], true) ?: [];
$names = array_column($d['domains'] ?? [], 'tenant_id', 'domain');
$ok(($names[$A['domain_name']] ?? null) == $tidA && ($names[$bHost] ?? null) == $tidB && ($names['c-only.example.test'] ?? null) == $tidC, 'the platform domain list shows every tenant\'s domains with their tenant');
$r = $http('POST', '/api/domains', ['domain' => 'p4.example.test', 'tenant_id' => $tidC, 'provision' => false], $rootA);
$p4 = (int) (json_decode($r['body'], true)['id'] ?? 0);
$ok($r['status'] === 201 && (int) $q('SELECT tenant_id FROM domains WHERE id = ?', [$p4])->fetchColumn() === $tidC, "the super-admin maps a domain to C while acting in A ({$r['status']})");
$ok($http('POST', '/api/domains', ['domain' => 'p4.example.test', 'tenant_id' => $tidB], $rootA)['status'] === 409, 'mapping a mapped domain again is 409');
$ok($http('POST', '/api/domains', ['domain' => 'p5.example.test', 'tenant_id' => 999999], $rootA)['status'] === 404, 'mapping to an unknown tenant is 404');
$r = $http('PUT', "/api/domains/{$p4}", ['tenant_id' => $tidB], $rootA);
$ok($r['status'] === 200 && (int) $q('SELECT tenant_id FROM domains WHERE id = ?', [$p4])->fetchColumn() === $tidB, "the domain moves to B ({$r['status']})");
$ok($branding('p4.example.test') === 'Footer ' . MARK_B, 'and its login page now carries B\'s branding');
$ok($http('POST', "/api/domains/{$p4}/primary", null, $rootA)['status'] === 200 && (int) $q('SELECT COUNT(*) FROM domains WHERE tenant_id = ? AND is_primary = 1', [$tidB])->fetchColumn() === 1
    && (int) $q('SELECT is_primary FROM domains WHERE id = ?', [$p4])->fetchColumn() === 1, 'make-primary leaves B with exactly one primary domain');
$ok($http('DELETE', "/api/domains/{$p4}", null, $rootA)['status'] === 200 && (int) $q('SELECT COUNT(*) FROM domains WHERE id = ?', [$p4])->fetchColumn() === 0, 'the domain is unmapped');
$ok($branding('p4.example.test') === 'Footer ' . MARK_A, 'an unmapped domain lands in the default tenant again');
$ok((int) $q('SELECT COUNT(*) FROM domains WHERE tenant_id = ? AND is_primary = 1', [$tidB])->fetchColumn() === 1, 'unmapping B\'s primary domain hands primary to its other domain');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action IN ('domain.map', 'domain.unmap') AND target = 'p4.example.test' AND username = ?", [$rootName])->fetchColumn() === 3, 'map, move and unmap are platform audit events');
$r = $http('POST', '/api/branding/save', ['__form' => ['domain' => $A['domain_name'], 'site_name' => 'Per-domain']], $identities['admin/session']);
$ok($r['status'] === 403, "a tenant admin can no longer write per-domain branding, even for its own domain ({$r['status']})");

// Super-admins: list across tenants, promote, demote, never the last one.
$d = json_decode($http('GET', '/api/platform/users', null, $rootA)['body'], true) ?: [];
$tenantsSeen = array_unique(array_column($d['users'] ?? [], 'tenant_id'));
$ok(in_array($tidA, array_map('intval', $tenantsSeen), true) && in_array($tidB, array_map('intval', $tenantsSeen), true) && ($d['super_admins'] ?? 0) === 1, 'the super-admin list spans both tenants and counts one super-admin');
$r = $http('PUT', "/api/platform/users/{$rootId}/super-admin", ['is_super_admin' => false], $rootA);
$ok($r['status'] === 400 && str_contains($r['body'], 'last super-admin') && (int) $q('SELECT is_super_admin FROM users WHERE id = ?', [$rootId])->fetchColumn() === 1, "the last super-admin cannot be demoted ({$r['status']})");
$r = $http('PUT', "/api/platform/users/{$B['users']['viewer']}/super-admin", ['is_super_admin' => true], $rootA);
$ok($r['status'] === 200 && (int) $q('SELECT is_super_admin FROM users WHERE id = ?', [$B['users']['viewer']])->fetchColumn() === 1, "the super-admin promotes B's viewer ({$r['status']})");
$bViewerS = ['session' => (string) $login($B['usernames']['viewer'], $bHost), 'host' => $bHost];
$ok($http('GET', '/api/tenants', null, $bViewerS)['status'] === 200, 'the promoted user reaches the platform API');
$users = json_decode($http('GET', '/api/users', null, $rootA)['body'], true) ?: [];
$ok(isset($users[0]) && array_key_exists('is_super_admin', $users[0]), 'GET /api/users carries is_super_admin for a super-admin');
$users = json_decode($http('GET', '/api/users', null, $identities['admin/session'])['body'], true) ?: [];
$ok(isset($users[0]) && !array_key_exists('is_super_admin', $users[0]), 'and hides it from a tenant admin');
$r = $http('PUT', "/api/platform/users/{$B['users']['viewer']}/super-admin", ['is_super_admin' => false], $bViewerS);
$ok($r['status'] === 200 && (int) $q('SELECT is_super_admin FROM users WHERE id = ?', [$B['users']['viewer']])->fetchColumn() === 0, 'a super-admin can demote themselves while another remains');
$ok($http('GET', '/api/tenants', null, $bViewerS)['status'] === 403, 'and the demotion applies to the live session at once');
$ok($http('PUT', "/api/platform/users/{$rootId}/super-admin", ['is_super_admin' => 'maybe'], $rootA)['status'] === 400, 'a non-boolean flag is 400');
$ok($http('PUT', '/api/platform/users/999999/super-admin', ['is_super_admin' => true], $rootA)['status'] === 404, 'an unknown user is 404');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action IN ('super_admin.add', 'super_admin.remove') AND username = ?", [$rootName])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action IN ('super_admin.add', 'super_admin.remove')", [$tidB])->fetchColumn() === 2, 'promotions and demotions are audited on the platform and in the user\'s tenant');

// System settings, apart from tenant settings.
$r = $http('GET', '/api/system/settings', null, $rootA);
$sys = json_decode($r['body'], true)['settings'] ?? [];
$ok($r['status'] === 200 && array_keys($sys) === ['max_concurrent_scans', 'scan_timeout'], 'GET /api/system/settings returns exactly the two system keys (the ping interval is per tenant): ' . implode(',', array_keys($sys)));
$r = $http('PUT', '/api/system/settings', ['max_concurrent_scans' => 5, 'scan_timeout' => '45'], $rootA);
$ok($r['status'] === 200 && $q("SELECT GROUP_CONCAT(CONCAT(`key`, '=', value) ORDER BY `key`) FROM settings WHERE `key` IN ('max_concurrent_scans', 'scan_timeout')")->fetchColumn() === 'max_concurrent_scans=5,scan_timeout=45', "the super-admin saves them ({$r['status']})");
foreach ([['max_concurrent_scans' => 0], ['scan_timeout' => 'x'], ['theme' => 'dark'], ['ping_monitor_interval' => 90]] as $bad) {
    $ok($http('PUT', '/api/system/settings', $bad, $rootA)['status'] === 400, 'an invalid system setting is 400: ' . json_encode($bad));
}
$ok((string) $q("SELECT value FROM settings WHERE `key` = 'max_concurrent_scans'")->fetchColumn() === '5', 'a refused save changes nothing');
foreach (['root' => $rootA, 'tenant admin' => $identities['admin/session']] as $label => $who) {
    $s = json_decode($http('GET', '/api/settings', null, $who)['body'], true) ?: [];
    $ok(!array_intersect(array_keys($s), ['max_concurrent_scans', 'scan_timeout']), "the tenant Settings API ({$label}) carries no system key");
}
$http('PUT', '/api/settings', ['max_concurrent_scans' => '9', 'scan_timeout' => '9'], $rootA);
$ok((string) $q("SELECT value FROM settings WHERE `key` = 'max_concurrent_scans'")->fetchColumn() === '5' && (int) $q("SELECT COUNT(*) FROM tenant_settings WHERE `key` IN ('max_concurrent_scans', 'scan_timeout')")->fetchColumn() === 0, 'PUT /api/settings no longer writes system keys anywhere');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'system_settings.update'")->fetchColumn() === 1, 'the system settings change is a platform audit event');

// Move a subnet A -> B: preview, conflicts, confirm; moved and left-behind rows.
$mv = $ins('subnets', ['tenant_id' => $tidA, 'name' => 'Mover', 'cidr' => '10.77.0.0/29', 'description' => 'moves to B']);
$mvIps = [];
foreach ([1, 2, 3] as $n) {
    $mvIps[$n] = $ins('ip_addresses', ['tenant_id' => $tidA, 'subnet_id' => $mv, 'ip' => "10.77.0.{$n}", 'hostname' => "mover{$n}", 'status' => 'in_use', 'open_ports' => '[]']);
    $ins('ip_history', ['tenant_id' => $tidA, 'ip_id' => $mvIps[$n], 'old_status' => 'free', 'new_status' => 'in_use', 'changed_by' => 'scanner']);
}
$ins('ping_targets', ['tenant_id' => $tidA, 'ip_id' => $mvIps[1], 'enabled' => 1]);
$ins('ping_history', ['tenant_id' => $tidA, 'ip_id' => $mvIps[1], 'latency' => 3, 'reachable' => 1]);
$ins('ip_tags', ['tenant_id' => $tidA, 'ip_id' => $mvIps[1], 'tag_id' => $A['tag']]);
$ins('ip_group_members', ['tenant_id' => $tidA, 'group_id' => $A['group'], 'ip_id' => $mvIps[2]]);
$sum = static function (string $table, int $tid, string $where = '', array $params = []) use ($q, $columns): string {
    $expr = 'CONCAT_WS(\'|\', ' . implode(', ', array_map(static fn ($c) => "COALESCE(`{$c}`, '\\\\N')", $columns[$table])) . ')';
    $row = $q("SELECT COUNT(*) AS n, COALESCE(SUM(CRC32({$expr})), 0) AS s FROM `{$table}` WHERE tenant_id = ? {$where}", [$tid, ...$params])->fetch();
    return "{$row['n']}:{$row['s']}";
};
$moving = implode(',', $mvIps);
$stay = static fn (int $tid) => [
    'subnets' => $sum('subnets', $tid, "AND id <> {$mv}"), 'ip_addresses' => $sum('ip_addresses', $tid, "AND id NOT IN ({$moving})"),
    'ip_history' => $sum('ip_history', $tid, "AND ip_id NOT IN ({$moving})"), 'ping_history' => $sum('ping_history', $tid, "AND ip_id NOT IN ({$moving})"),
    'ip_group_members' => $sum('ip_group_members', $tid, "AND ip_id NOT IN ({$moving})"), 'ip_tags' => $sum('ip_tags', $tid, "AND ip_id NOT IN ({$moving})"),
    'tags' => $sum('tags', $tid), 'ip_groups' => $sum('ip_groups', $tid), 'users' => $sum('users', $tid), 'scan_jobs' => $sum('scan_jobs', $tid),
];
$fullA = $checksum($tidA);
$fullB = $checksum($tidB);
$r = $http('GET', "/api/tenants/{$tidA}/movable", null, $rootA);
$mvList = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && in_array('Mover', array_column($mvList['subnets'] ?? [], 'name'), true) && $leak($r['body']) === null, "the movable list of A holds Mover and nothing of B ({$r['status']})");
$r = $http('POST', '/api/tenants/move', ['from' => $tidA, 'to' => $tidB, 'subnets' => [$A['subnet']], 'dry_run' => true], $rootA);
$ok($r['status'] === 409 && str_contains($r['body'], 'already exists') && $fullA === $checksum($tidA), "moving A's LAN into B, which has the same CIDR, is a 409 conflict and changes nothing ({$r['status']})");
$r = $http('POST', '/api/tenants/move', ['from' => $tidA, 'to' => $tidB, 'subnets' => [$B['subnet']], 'dry_run' => true], $rootA);
$ok($r['status'] === 404, "a subnet id that is not in the source tenant is 404 ({$r['status']})");
$r = $http('POST', '/api/tenants/move', ['from' => $tidA, 'to' => $tidA, 'subnets' => [$mv], 'dry_run' => true], $rootA);
$ok($r['status'] === 400, 'moving into the same tenant is 400');
$r = $http('POST', '/api/tenants/move', ['from' => $tidA, 'to' => $tidB, 'subnets' => [$mv], 'dry_run' => true], $rootA);
$body = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 409 && array_filter($body['conflicts'] ?? [], static fn ($c) => str_contains($c, 'COLO-01')) && $fullA === $checksum($tidA), "a member IP of a group that stays is a listed conflict ({$r['status']} " . substr($r['body'], 0, 200) . ')');
$req = ['from' => $tidA, 'to' => $tidB, 'subnets' => [$mv], 'options' => ['drop_cross_group_members' => true], 'dry_run' => true];
$r = $http('POST', '/api/tenants/move', $req, $rootA);
$prev = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && $prev['dry_run'] === true && ($prev['counts']['moved']['subnets'] ?? 0) === 1 && ($prev['counts']['moved']['ip_addresses'] ?? 0) === 3
    && ($prev['counts']['moved']['ip_history'] ?? 0) === 3 && ($prev['counts']['deleted']['ip_group_members'] ?? 0) === 1, 'the dry run previews 1 subnet, 3 IPs, 3 history rows and 1 dropped membership: ' . json_encode($prev['counts'] ?? null));
$ok($fullA === $checksum($tidA) && $fullB === $checksum($tidB) && (int) $q('SELECT tenant_id FROM subnets WHERE id = ?', [$mv])->fetchColumn() === $tidA, 'the dry run rolled back: neither tenant changed');
$stayA = $stay($tidA);
$stayB = $stay($tidB);
$req['dry_run'] = false;
$r = $http('POST', '/api/tenants/move', $req, $rootA);
$done = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && $done['counts'] == $prev['counts'], "the confirmed move does exactly what the preview showed ({$r['status']})");
$ok((int) $q('SELECT tenant_id FROM subnets WHERE id = ?', [$mv])->fetchColumn() === $tidB
    && (int) $q("SELECT COUNT(*) FROM ip_addresses WHERE tenant_id = ? AND id IN ({$moving}) AND subnet_id = ?", [$tidB, $mv])->fetchColumn() === 3
    && (int) $q("SELECT COUNT(*) FROM ip_history WHERE tenant_id = ? AND ip_id IN ({$moving})", [$tidB])->fetchColumn() === 3
    && (int) $q("SELECT COUNT(*) FROM ping_history WHERE tenant_id = ? AND ip_id IN ({$moving})", [$tidB])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM ip_group_members WHERE ip_id IN ({$moving})")->fetchColumn() === 0, 'the subnet, its IPs, history and ping rows are in B, ids kept; the split group membership is gone');
$tagB = $q("SELECT t.name FROM ip_tags it JOIN tags t ON t.id = it.tag_id AND t.tenant_id = it.tenant_id WHERE it.ip_id = ?", [$mvIps[1]])->fetchColumn();
$ok($tagB === 'shared-tag' && (int) $q('SELECT tenant_id FROM ip_tags WHERE ip_id = ?', [$mvIps[1]])->fetchColumn() === $tidB, "the IP's tag maps to B's own tag of the same name");
$ok($stayA === $stay($tidA), 'every row A keeps is unchanged: ' . $diff($stayA, $stay($tidA)));
$ok($stayB === $stay($tidB), 'every row B already had is unchanged: ' . $diff($stayB, $stay($tidB)));
$ok(str_contains($http('GET', '/api/subnets', null, $bAdmin)['body'], 'Mover') && !str_contains($http('GET', '/api/subnets', null, $identities['admin/session'])['body'], 'Mover'), "B's admin now sees Mover and A's admin no longer does");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND username = ? AND action = 'tenant.move'", [$rootName])->fetchColumn() >= 1, 'the move is a platform audit event under the super-admin\'s name');
$r = $http('POST', '/api/tenants/move', $req, $rootA);
$ok($r['status'] === 404, "repeating the move finds nothing left in A ({$r['status']})");
$r = $http('GET', '/api/platform/audit', null, $rootA);
$ok($r['status'] === 200 && str_contains($r['body'], 'tenant.create') && !str_contains($r['body'], '"ip.update"'), 'the platform audit view lists platform events only');
$q('DELETE FROM tenant_settings WHERE tenant_id = ?', [$tidC]);
$q('DELETE FROM tags WHERE tenant_id = ?', [$tidC]);
$q('DELETE FROM exposure_rules WHERE tenant_id = ?', [$tidC]);
$q('DELETE FROM audit_log WHERE tenant_id = ?', [$tidC]);
$q('DELETE FROM domains WHERE tenant_id = ?', [$tidC]);
$q('DELETE FROM tenants WHERE id = ?', [$tidC]);

// ---------------------------------------------------------------------------------------------
$step('Sign-in factors: TOTP, recovery codes, passkeys and 2FA resets stay in their tenant');
$q('DELETE FROM auth_throttle');
$factorRows = static function (int $tid, ?int $user = null) use ($q): string {
    $n = [];
    foreach (['user_totp', 'user_recovery_codes', 'webauthn_credentials'] as $t) {
        $n[] = $t . '=' . $q("SELECT COUNT(*) FROM `{$t}` WHERE tenant_id = ?" . ($user !== null ? ' AND user_id = ' . $user : ''), [$tid])->fetchColumn();
    }
    return implode(' ', $n);
};
$cookieOf = static function (array $r): ?string {
    $c = null;
    foreach ($r['headers'] as $line) {
        if (preg_match('/^Set-Cookie:\s*(roxy_ipam_sid=[^;]+)/i', $line, $m)) {
            $c = $m[1];
        }
    }
    return $c;
};
$bFactors = $factorRows($tidB);
$ok($bFactors === 'user_totp=1 user_recovery_codes=3 webauthn_credentials=1', "B's seeded factors: {$bFactors}");

// The A user with TOTP: password -> pending -> code.
$mfaName = strtolower(MARK_A) . '-mfa';
$r = $http('POST', '/api/auth/login', ['username' => $mfaName, 'password' => PASSWORD]);
$pending = ['session' => (string) $cookieOf($r)];
$ok($r['status'] === 200 && (json_decode($r['body'], true)['two_factor_required'] ?? false) === true, "a TOTP user's password answers two_factor_required ({$r['status']} " . trim($r['body']) . ')');
$ok($http('GET', '/api/auth/me', null, $pending)['status'] === 401, 'the pending sign-in is not a session');
$ok($http('GET', '/api/auth/me', null, $pending + ['host' => $bHost])['status'] === 401, "and it does not work at {$bHost}");
$r = $http('POST', '/api/auth/2fa', ['code' => Totp::code($B['mfa_secret'], Totp::step())], $pending);
$ok($r['status'] === 401, "tenant B's TOTP code does not complete A's sign-in ({$r['status']})");
$r = $http('POST', '/api/auth/2fa', ['recovery_code' => strtolower(MARK_B) . 'recovery1'], $pending);
$ok($r['status'] === 401, "tenant B's recovery code does not complete it ({$r['status']})");
for ($i = 0; $i < 3; $i++) {
    $r = $http('POST', '/api/auth/2fa', ['code' => '000000'], $pending);
}
$ok($r['status'] === 429, "five wrong codes lock the second step ({$r['status']} " . trim($r['body']) . ')');
$r = $http('POST', '/api/auth/2fa', ['code' => Totp::code($A['mfa_secret'], Totp::step())], $pending);
$ok($r['status'] === 429, 'while locked, the right code is refused too');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.2fa_failed' AND target = ?", [$tidA, $mfaName])->fetchColumn() === 5
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.2fa_locked'", [$tidA])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action LIKE 'auth.2fa%'", [$tidB])->fetchColumn() === 0, "failures and the lock are audited in A only");
$q('DELETE FROM auth_throttle');
$code = Totp::code($A['mfa_secret'], Totp::step());
$r = $http('POST', '/api/auth/2fa', ['code' => $code], $pending);
$mfaA = ['session' => (string) ($cookieOf($r) ?? $pending['session'])];
$ok($r['status'] === 200 && $http('GET', '/api/auth/me', null, $mfaA)['status'] === 200, "the right code completes the sign-in ({$r['status']} " . trim($r['body']) . ')');
$r = $http('POST', '/api/auth/login', ['username' => $mfaName, 'password' => PASSWORD]);
$again = ['session' => (string) $cookieOf($r)];
$ok($http('POST', '/api/auth/2fa', ['code' => $code], $again)['status'] === 401, 'the same code cannot be used twice');
$q('DELETE FROM auth_throttle');

// Own factors only.
$r = $http('GET', '/api/auth/passkeys', null, $mfaA);
$ok($r['status'] === 200 && str_contains($r['body'], 'passkey ' . MARK_A) && $leak($r['body']) === null, 'the A user lists its own passkey and nothing of B');
$r = $http('GET', '/api/auth/2fa', null, $mfaA);
$st = json_decode($r['body'], true) ?: [];
$ok(($st['totp'] ?? null) === true && ($st['recovery_left'] ?? null) === 3 && ($st['passkeys'] ?? null) === 1, 'GET /api/auth/2fa reports the A user\'s own factors: ' . trim($r['body']));
$ok($http('DELETE', "/api/auth/passkeys/{$B['passkey']}", null, $mfaA)['status'] === 404 && $http('PUT', "/api/auth/passkeys/{$B['passkey']}", ['name' => 'x'], $mfaA)['status'] === 404, "B's passkey cannot be renamed or deleted from A");
$ok($http('DELETE', "/api/auth/passkeys/{$A['passkey']}", null, $identities['admin/session'])['status'] === 404, "A's admin cannot delete another A user's passkey through the self-service route");
$ok($http('GET', '/api/auth/passkeys', null, $identities['admin/key'])['status'] === 403, 'API keys cannot manage sign-in factors');
$r = $http('GET', '/api/users', null, $identities['admin/session']);
$mfaRow = array_values(array_filter(json_decode($r['body'], true) ?: [], static fn ($u) => $u['username'] === $mfaName))[0] ?? [];
$ok(($mfaRow['totp'] ?? null) === true && ($mfaRow['passkeys'] ?? null) === 1, "A's users list shows the user's 2FA");

// A passkey of tenant B (registered for B's domain) presented at A's host: the generic error.
$local = ['host' => 'localhost:' . $port];
$pkCookie = 'roxy_ipam_sid=pk' . bin2hex(random_bytes(8));
$r = $http('POST', '/api/auth/passkey/options', null, $local + ['session' => $pkCookie]);
$pkWho = $local + ['session' => (string) ($cookieOf($r) ?? $pkCookie)];
$ok($r['status'] === 200 && (json_decode($r['body'], true)['publicKey']['rpId'] ?? null) === 'localhost', 'passkey options at localhost carry RP ID localhost: ' . substr(trim($r['body']), 0, 120));
$cd = rtrim(strtr(base64_encode(json_encode(['type' => 'webauthn.get', 'challenge' => json_decode($r['body'], true)['publicKey']['challenge'] ?? '', 'origin' => 'http://localhost:' . $port])), '+/', '-_'), '=');
$r = $http('POST', '/api/auth/passkey/login', ['id' => $B['passkey_cred'], 'clientDataJSON' => $cd, 'authenticatorData' => 'AAAA', 'signature' => 'AAAA'], $pkWho);
$wrongPw = $http('POST', '/api/auth/login', ['username' => $B['usernames']['viewer'], 'password' => PASSWORD]);
$ok($r['status'] === 401 && $r['body'] === $wrongPw['body'], "B's passkey at A's host gets exactly the wrong-domain password answer ({$r['status']} " . trim($r['body']) . ')');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.passkey_failed' AND details LIKE '%other-domain%'", [$tidB])->fetchColumn() === 1, "the refusal is audited in B's tenant with reason other-domain");
$q('DELETE FROM auth_throttle');

// Admin resets.
$r = $http('POST', "/api/users/{$B['mfa_user']}/reset-2fa", null, $identities['admin/session']);
$ok($r['status'] === 404 && $factorRows($tidB) === $bFactors, "A's admin cannot reset B's user ({$r['status']})");
$r = $http('POST', "/api/users/{$A['mfa_user']}/reset-2fa", null, $bAdmin);
$ok($r['status'] === 404, "B's admin cannot reset A's user ({$r['status']})");
foreach (['operator', 'viewer', 'client'] as $role) {
    $ok(in_array($http('POST', "/api/users/{$A['mfa_user']}/reset-2fa", null, $identities["{$role}/session"])['status'], [403], true), "an A {$role} cannot reset 2FA");
}
$q('INSERT INTO user_totp (tenant_id, user_id, secret_enc, enabled_at) VALUES (?, ?, ?, UTC_TIMESTAMP())', [$tidA, $rootId, 'k1:placeholder']);
$r = $http('POST', "/api/users/{$rootId}/reset-2fa", null, $identities['admin/session']);
$ok($r['status'] === 403 && (int) $q('SELECT COUNT(*) FROM user_totp WHERE user_id = ?', [$rootId])->fetchColumn() === 1, "a tenant admin cannot reset a super-admin's 2FA ({$r['status']})");
$r = $http('POST', "/api/users/{$rootId}/reset-2fa", null, $rootA);
$ok($r['status'] === 200 && (int) $q('SELECT COUNT(*) FROM user_totp WHERE user_id = ?', [$rootId])->fetchColumn() === 0, "a super-admin can reset a super-admin's 2FA ({$r['status']})");
$r = $http('POST', "/api/users/{$A['mfa_user']}/reset-2fa", null, $identities['admin/session']);
$ok($r['status'] === 200 && $factorRows($tidA, $A['mfa_user']) === 'user_totp=0 user_recovery_codes=0 webauthn_credentials=0' && $factorRows($tidB) === $bFactors, "A's admin resets A's user: A's factors gone, B's unchanged ({$r['status']} " . trim($r['body']) . ')');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.2fa_reset' AND target = ?", [$tidA, $mfaName])->fetchColumn() === 1, 'the reset is audited in A');
$r = $http('POST', '/api/auth/login', ['username' => $mfaName, 'password' => PASSWORD]);
$ok($r['status'] === 200 && !isset(json_decode($r['body'], true)['two_factor_required']), 'after the reset the user signs in with the password alone');

// CLI reset.
$bMfaName = (string) $q('SELECT username FROM users WHERE id = ?', [$B['mfa_user']])->fetchColumn();
[$code, $out] = $sh('bin/tenant.php user reset-2fa ' . escapeshellarg($bMfaName) . ' --dry-run');
$ok($code === 0 && str_contains($out, 'passkeys 1') && $factorRows($tidB) === $bFactors, 'user reset-2fa --dry-run counts and changes nothing: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php user reset-2fa ' . escapeshellarg($bMfaName));
$ok($code === 0 && $factorRows($tidB) === 'user_totp=0 user_recovery_codes=0 webauthn_credentials=0', 'user reset-2fa removes the factors: ' . trim($out));
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.2fa_reset'", [$tidB])->fetchColumn() === 1 && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'auth.2fa_reset'")->fetchColumn() === 1, 'audited in B and as a platform event');
[$code, $out] = $sh('bin/tenant.php user reset-2fa ' . escapeshellarg($bMfaName));
$ok($code === 0 && str_contains($out, 'no changes'), 'running it again is a no-op: ' . trim($out));
[$code, $out] = $sh('bin/tenant.php user reset-2fa nobody-here');
$ok($code === 1, 'an unknown user is an error: ' . trim($out));

// Locking out a tenant-B username from A's host: the lock is audited in B (its admins see the attack).
$q('DELETE FROM auth_throttle');
$before = (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_locked'", [$tidB])->fetchColumn();
for ($i = 0; $i < 5; $i++) {
    $r = $http('POST', '/api/auth/login', ['username' => $B['usernames']['operator'], 'password' => 'not-the-password']);
}
$r = $http('POST', '/api/auth/login', ['username' => $B['usernames']['operator'], 'password' => PASSWORD], ['host' => $bHost]);
$ok($r['status'] === 429, "five wrong passwords lock the username at that address, also at its own host ({$r['status']})");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_locked'", [$tidB])->fetchColumn() === $before + 1, "the lock is audited once, in the user's own tenant");
$q('DELETE FROM auth_throttle');
$r = $http('POST', '/login', ['__form' => ['csrf' => 'x', 'username' => $B['usernames']['viewer'], 'password' => PASSWORD]], null);
$ok($r['status'] === 400 && $leak(str_replace($B['usernames']['viewer'], '', $r['body'])) === null, 'the form login echoes nothing of B but the username typed');

// The pages.
$r = $http('GET', '/.well-known/change-password', null, null);
$ok($r['status'] === 302 && in_array('Location: /security#password', $r['headers'], true), '/.well-known/change-password redirects to the password form');
$r = $http('GET', '/login', null, null);
$ok($r['status'] === 200 && str_contains($r['body'], 'method="post" action="/login"') && str_contains($r['body'], 'autocomplete="current-password"'), '/login is a native POST form');
preg_match('/name="csrf" value="([0-9a-f]+)"/', $r['body'], $m);
$form = ['session' => (string) $cookieOf($r)];
$r = $http('POST', '/login', ['__form' => ['csrf' => $m[1] ?? '', 'username' => $A['usernames']['viewer'], 'password' => PASSWORD]], $form);
$ok($r['status'] === 303 && in_array('Location: /', $r['headers'], true), "a form sign-in redirects with 303 ({$r['status']})");
$r = $http('POST', '/login', ['__form' => ['csrf' => 'forged', 'username' => $A['usernames']['viewer'], 'password' => PASSWORD]], null);
$ok($r['status'] === 400, "a form sign-in without the CSRF token is refused ({$r['status']})");
$q('DELETE FROM auth_throttle');

// ---------------------------------------------------------------------------------------------
$step('Hardening: client address, sign-in throttling, CSRF on every state-changing route, /api/auth/me with a key, /admin redirects');
$q('DELETE FROM auth_throttle');
$viewerName = $A['usernames']['viewer'];
$loginIp = static function (?string $from, ?string $xff, array $extra = []) use ($http, $q, $viewerName, $tidA): array {
    $who = $extra + ($from !== null ? ['from' => $from] : []) + ($xff !== null ? ['headers' => ['X-Forwarded-For: ' . $xff]] : []);
    $r = $http('POST', '/api/auth/login', ['username' => $viewerName, 'password' => PASSWORD], $who ?: null);
    $ip = $q("SELECT JSON_VALUE(details, '$.ip') FROM audit_log WHERE tenant_id = ? AND action = 'auth.login' AND target = ? ORDER BY id DESC LIMIT 1", [$tidA, $viewerName])->fetchColumn();
    return [$r['status'], (string) $ip];
};

// X-Forwarded-For: ignored unless the connection comes from TRUSTED_PROXIES (127.0.0.3 here).
[$st, $ip] = $loginIp(null, '203.0.113.9');
$ok($st === 200 && $ip === '127.0.0.1', "X-Forwarded-For from an untrusted peer does not change the recorded address ({$st} {$ip})");
[$st, $ip] = $loginIp('127.0.0.3', '198.51.100.7, 203.0.113.9');
$ok($st === 200 && $ip === '203.0.113.9', "from a trusted proxy the right-most untrusted X-Forwarded-For entry is the client ({$st} {$ip})");
[$st, $ip] = $loginIp('127.0.0.3', '198.51.100.7, 127.0.0.3');
$ok($st === 200 && $ip === '198.51.100.7', "trusted hops in X-Forwarded-For are skipped ({$st} {$ip})");
[$st, $ip] = $loginIp('127.0.0.3', 'not-an-address');
$ok($st === 200 && $ip === '127.0.0.3', "a garbage X-Forwarded-For from a trusted proxy falls back to the proxy ({$st} {$ip})");

$probe = stream_socket_server('tcp://127.0.0.1:0');
$plainPort = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
fclose($probe);
$plainEnv = $envPrefix . 'TRUSTED_PROXIES= ';
$plainLog = sys_get_temp_dir() . '/roxipam-isolation-plain-' . getmypid() . '.log';
$plain = proc_open(
    'exec env ' . $plainEnv . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $plainPort . ' -t public public/index.php',
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', $plainLog, 'a'], 2 => ['file', $plainLog, 'a']],
    $plainPipes,
    $root
);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $plainPort); $i++) {
    usleep(100_000);
}
$ok(@fsockopen('127.0.0.1', $plainPort) !== false, "the second app answers on {$plainPort}: " . substr((string) @file_get_contents($plainLog), 0, 800)) || exit(1);
[$st, $ip] = $loginIp('127.0.0.3', '203.0.113.9', ['base' => "http://127.0.0.1:{$plainPort}"]);
$ok($st === 200 && $ip === '127.0.0.3', "without TRUSTED_PROXIES even that peer's X-Forwarded-For is ignored ({$st} {$ip})");
proc_terminate($plain);
@unlink($plainLog);
$q('DELETE FROM auth_throttle');

// Password step: an attacker address cannot lock the user out of another address.
$opName = $A['usernames']['operator'];
$try = static fn (string $from, string $password, string $user = '') => $http('POST', '/api/auth/login', ['username' => $user !== '' ? $user : $opName, 'password' => $password], ['from' => $from]);
$lockedBefore = (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_locked'", [$tidA])->fetchColumn();
for ($i = 0; $i < 5; $i++) {
    $try('127.0.0.2', 'not-the-password');
}
$ok($try('127.0.0.2', PASSWORD)['status'] === 429, 'five failures lock the username at the attacker address, even with the right password');
$ok($try('127.0.0.1', PASSWORD)['status'] === 200, 'the same user still signs in from another address');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_locked' AND JSON_VALUE(details, '$.by') = 'username+address' AND JSON_VALUE(details, '$.ip') = '127.0.0.2'", [$tidA])->fetchColumn() === 1
    && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_locked'", [$tidA])->fetchColumn() === $lockedBefore + 1, 'the username+address lock is audited once with the attacker address');
for ($i = 0; $i < 4; $i++) {
    $try('127.0.0.4', 'not-the-password');
}
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_suspicious' AND target = ?", [$tidA, $opName])->fetchColumn() === 0, 'nine failures across addresses raise no signal yet');
$t0 = microtime(true);
$r = $try('127.0.0.5', 'not-the-password');
$ok($r['status'] === 401 && (int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.login_suspicious' AND target = ?", [$tidA, $opName])->fetchColumn() === 1, "the tenth failure from any address is audited as auth.login_suspicious ({$r['status']})");
$ok(microtime(true) - $t0 >= 0.9, 'and failures for that username are then answered after a delay');
$ok($try('127.0.0.1', PASSWORD)['status'] === 200, 'the soft signal never locks the user out of a clean address');
$ok($try('127.0.0.5', PASSWORD)['status'] === 200, 'nor out of an address below its own limit');
$q('DELETE FROM auth_throttle');

// Password step: the looser per-address limit across usernames.
for ($i = 0; $i < 30; $i++) {
    $try('127.0.0.6', 'not-the-password', "nobody-{$i}");
}
$ok($try('127.0.0.6', PASSWORD)['status'] === 429, '30 failures across usernames lock the address, even for a real user with the right password');
$ok($try('127.0.0.1', PASSWORD)['status'] === 200, 'other addresses are not affected');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'auth.login_locked' AND JSON_VALUE(details, '$.by') = 'address'")->fetchColumn() >= 1, 'the address lock is audited');
$q('DELETE FROM auth_throttle');

// TOTP step: the same per user+address lock, and a clean address still completes it.
$totpSecret = Totp::generateSecret();
$q('DELETE FROM user_totp WHERE user_id = ?', [$A['mfa_user']]);
$q('INSERT INTO user_totp (tenant_id, user_id, secret_enc, enabled_at) VALUES (?, ?, ?, UTC_TIMESTAMP())', [$tidA, $A['mfa_user'], AppKey::seal($totpSecret, 'totp:' . $A['mfa_user'])]);
$r = $http('POST', '/api/auth/login', ['username' => $mfaName, 'password' => PASSWORD]);
$pending = ['session' => (string) $cookieOf($r)];
$ok((json_decode($r['body'], true)['two_factor_required'] ?? false) === true, 'the re-seeded TOTP user gets the second step');
for ($i = 0; $i < 5; $i++) {
    $r = $http('POST', '/api/auth/2fa', ['code' => '000000'], $pending + ['from' => '127.0.0.2']);
}
$ok($r['status'] === 429 && $http('POST', '/api/auth/2fa', ['code' => Totp::code($totpSecret, Totp::step())], $pending + ['from' => '127.0.0.2'])['status'] === 429, 'five wrong codes lock the code step at that address, right code included');
$r = $http('POST', '/api/auth/2fa', ['code' => Totp::code($totpSecret, Totp::step())], $pending + ['from' => '127.0.0.1']);
$ok($r['status'] === 200, "another address completes the same sign-in ({$r['status']} " . trim($r['body']) . ')');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.2fa_locked' AND JSON_VALUE(details, '$.by') = 'user+address' AND JSON_VALUE(details, '$.ip') = '127.0.0.2'", [$tidA])->fetchColumn() === 1, 'the code-step lock is audited with by=user+address');
$q('DELETE FROM user_totp WHERE user_id = ?', [$A['mfa_user']]);
$q('DELETE FROM auth_throttle');

// Passkeys: failures with a known passkey lock per user+address only.
$pkCred = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$q('INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, user_handle, rp_id, name, public_key, sign_count, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, UTC_TIMESTAMP())',
    [$tidA, $A['mfa_user'], $pkCred, 'handle-hardening', 'localhost', 'hardening passkey', "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"]);
$passkeyTry = static function (string $from) use ($http, $port, $cookieOf, $pkCred): int {
    $who = ['host' => 'localhost:' . $port, 'from' => $from, 'session' => 'roxy_ipam_sid=pk' . bin2hex(random_bytes(8))];
    $r = $http('POST', '/api/auth/passkey/options', null, $who);
    $who['session'] = (string) ($cookieOf($r) ?? $who['session']);
    $challenge = json_decode($r['body'], true)['publicKey']['challenge'] ?? '';
    $cd = rtrim(strtr(base64_encode(json_encode(['type' => 'webauthn.get', 'challenge' => $challenge, 'origin' => 'http://localhost:' . $port])), '+/', '-_'), '=');
    return $http('POST', '/api/auth/passkey/login', ['id' => $pkCred, 'clientDataJSON' => $cd, 'authenticatorData' => 'AAAA', 'signature' => 'AAAA'], $who)['status'];
};
for ($i = 0; $i < 5; $i++) {
    $passkeyTry('127.0.0.2');
}
$ok($passkeyTry('127.0.0.2') === 429, 'five failed assertions for one passkey lock it at that address');
$ok($passkeyTry('127.0.0.1') === 401, 'the same passkey is not locked at another address (a bad signature is still refused)');
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND action = 'auth.passkey_failed' AND JSON_VALUE(details, '$.by') = 'user+address'", [$tidA])->fetchColumn() === 1, 'the passkey lock is audited in the owner tenant');
$q('DELETE FROM webauthn_credentials WHERE credential_id = ?', [$pkCred]);
$q('DELETE FROM auth_throttle');

// CSRF: every state-changing route refuses a cross-site request, and every cookie-authenticated
// API write without X-Requested-With; the server-rendered forms refuse a post without the token.
$adminCookie = ['session' => (string) $login($A['usernames']['admin'])];
$beforeA = $checksum($tidA);
$beforeB = $checksum($tidB);
$concrete = static fn (string $pattern): string => (string) preg_replace(['/\(\\\\d\+\)/', '/\([^)]*\)/'], ['987654', 'x'], $pattern);
$writes = array_values(array_filter(array_keys($routes), static fn (string $r): bool => !str_starts_with($r, 'GET ')));
$ok(count($writes) > 90, 'the route table lists the state-changing routes (' . count($writes) . ')');
foreach ($writes as $route) {
    [$method, $pattern] = explode(' ', $route, 2);
    $path = $concrete($pattern);
    $form = !str_starts_with($pattern, '/api/');
    $body = $form ? ['__form' => ['x' => '1']] : ['x' => 1];
    $r = $http($method, $path, $body, $adminCookie + ['headers' => ['Origin: https://evil.example']]);
    $ok($r['status'] === 403 && str_contains($r['body'], 'Cross-site request refused'), "{$route}: a foreign Origin is refused ({$r['status']})");
    $r = $http($method, $path, $body, $adminCookie + ['headers' => ['Origin: null']]);
    $ok($r['status'] === 403, "{$route}: Origin null is refused ({$r['status']})");
    $r = $http($method, $path, $body, $adminCookie + ['headers' => ['Sec-Fetch-Site: cross-site']]);
    $ok($r['status'] === 403, "{$route}: Sec-Fetch-Site cross-site is refused ({$r['status']})");
    if (str_starts_with($pattern, '/api/agent/')) {
        $r = $http($method, $path, ['x' => 1], $adminCookie);
        $ok($r['status'] === 401, "{$route}: a session cookie does not authenticate an agent route ({$r['status']})");
    } elseif (!$form) {
        $r = $http($method, $path, $body, $adminCookie + ['xhr' => false]);
        $ok($r['status'] === 403 && str_contains($r['body'], 'Direct API access is not allowed'), "{$route}: a cookie request without X-Requested-With is refused ({$r['status']})");
    } else {
        $page = $http('GET', $pattern === '/setup' ? '/login' : $pattern, null, null);
        $formCookie = ['session' => (string) ($cookieOf($page) ?? '')];
        $r = $http($method, $path, ['__form' => ['username' => $A['usernames']['admin'], 'password' => PASSWORD, 'code' => '000000']], $formCookie + ['xhr' => false]);
        $ok(in_array($r['status'], [302, 303, 400, 403], true) && $cookieOf($r) === null, "{$route}: a form post without the CSRF token is refused ({$r['status']})");
        if ($formCookie['session'] !== '') {
            $ok($http('GET', '/api/auth/me', null, $formCookie)['status'] === 401, "{$route}: and signs nobody in");
        }
    }
}
$ok($beforeA === $checksum($tidA) && $beforeB === $checksum($tidB), 'the refused requests changed no row of either tenant: ' . $diff($beforeA, $checksum($tidA)) . ' ' . $diff($beforeB, $checksum($tidB)));
$r = $http('PUT', '/api/settings', ['alert_subnet_threshold' => '82'], $adminCookie + ['headers' => ['Origin: ' . $base, 'Sec-Fetch-Site: same-origin']]);
$ok($r['status'] === 200, "a same-origin write with X-Requested-With passes ({$r['status']} " . substr(trim($r['body']), 0, 120) . ')');
$r = $http('PUT', '/api/settings', ['alert_subnet_threshold' => '83'], ['key' => $A['keys']['admin']]);
$ok($r['status'] === 200, "an API-key write needs no browser headers ({$r['status']})");

// /api/auth/me answers for an API key: the key's user and tenant.
$aSlug = (string) $q('SELECT slug FROM tenants WHERE id = ?', [$tidA])->fetchColumn();
$r = $http('GET', '/api/auth/me', null, ['key' => $A['keys']['operator']]);
$me = json_decode($r['body'], true) ?: [];
$ok($r['status'] === 200 && ($me['username'] ?? null) === $A['usernames']['operator'] && ($me['role'] ?? null) === 'operator' && ($me['tenant']['slug'] ?? null) === $aSlug && ($me['home_tenant_id'] ?? null) === $tidA && ($me['auth'] ?? null) === 'api_key', '/api/auth/me with an API key returns the key user and tenant: ' . trim($r['body']));
$ok($http('GET', '/api/auth/me', null, ['key' => 'rxk_not-a-key'])['status'] === 401, '/api/auth/me with an unknown key is 401');
$ok($http('GET', '/api/auth/me', null, ['key' => $A['keys']['viewer'], 'host' => $bHost])['status'] === 403, "/api/auth/me with A's key at B's host is 403");
$ok((json_decode($http('GET', '/api/auth/me', null, $adminCookie)['body'], true)['auth'] ?? null) === 'session', '/api/auth/me with a session says so');

// The legacy /admin panel is gone: its pages redirect, and nothing there signs anyone in.
foreach (['/admin' => '/branding', '/admin/login' => '/login', '/admin/branding' => '/branding'] as $from => $to) {
    $r = $http('GET', $from, null, null);
    $ok($r['status'] === 301 && in_array('Location: ' . $to, $r['headers'], true), "GET {$from} is a 301 to {$to} ({$r['status']})");
}
$loginsBefore = (int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login'")->fetchColumn();
$r = $http('POST', '/admin/login', ['__form' => ['username' => $A['usernames']['admin'], 'password' => PASSWORD]], null);
$ok($r['status'] === 404 && $cookieOf($r) === null || ($cookieOf($r) !== null && $http('GET', '/api/auth/me', null, ['session' => (string) $cookieOf($r)])['status'] === 401), "POST /admin/login with the right password does not authenticate ({$r['status']})");
$ok((int) $q("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login'")->fetchColumn() === $loginsBefore, 'and records no sign-in');
foreach (['/admin/logout', '/admin/branding', '/admin/branding/reset'] as $gone) {
    $ok($http('POST', $gone, ['__form' => ['site_name' => 'x']], $adminCookie)['status'] === 404, "POST {$gone} no longer exists");
}
$q('DELETE FROM auth_throttle');

// ---------------------------------------------------------------------------------------------
$step('Guard: an unscoped statement raises TenantScopeError');
$raised = false;
try {
    Tenant::run($tidA, static fn () => Database::all('SELECT * FROM subnets'));
} catch (TenantScopeError) {
    $raised = true;
}
$ok($raised, 'SELECT * FROM subnets outside Tenant::system() raises TenantScopeError');
$raised = false;
try {
    Tenant::run($tidA, static fn () => Database::all('SELECT * FROM subnets WHERE tenant_id = @tenant'));
} catch (TenantScopeError) {
    $raised = true;
}
$ok(!$raised, 'the anchored form runs');
$rows = Tenant::run($tidB, static fn () => Database::all('SELECT cidr, name FROM subnets WHERE tenant_id = @tenant'));
$ok($rows !== [] && !array_filter($rows, static fn ($r) => str_contains($r['name'], MARK_A) || $r['name'] === 'Auto A'), 'inside tenant B, @tenant reads only B');

$appended = is_file($guardLog) ? (string) file_get_contents($guardLog, false, null, $guardLogStart) : '';
$errors = array_filter(explode("\n", $appended), static fn ($l) => str_contains($l, 'TenantScopeError') && !str_contains($l, 'FROM subnets:') && !str_contains($l, 'SELECT * FROM subnets'));
$ok(!$errors, 'no TenantScopeError in storage/logs/tenant-guard.log during the run: ' . implode(' | ', array_slice($errors, 0, 5)));
$serverOut = (string) @file_get_contents($serverLog);
$ok(!str_contains($serverOut, 'TenantScopeError') && !str_contains($serverOut, 'PHP Fatal'), 'the web server logged no TenantScopeError or fatal error: ' . substr(implode(' | ', array_filter(explode("\n", $serverOut), static fn ($l) => str_contains($l, 'Fatal') || str_contains($l, 'TenantScopeError'))), 0, 600));

proc_terminate($server);
@unlink($serverLog);
printf("\n%d checks, %d failed.\n", $checks, count($failures));
exit($failures ? 1 : 0);
